#!/usr/bin/env python3
"""seed-demo-data.py — populate /var/lib/remotepower-demo/ with a fake homelab.

For the public demo sandbox at e.g. demo.example.com. Pair this
with ``RP_READ_ONLY=1`` in the demo gunicorn unit's environment
(install-demo.sh's ``remotepower-wsgi-demo`` service) so visitors can
browse but not modify.

Run as the app-server user so file ownership stays correct:

    sudo -u www-data python3 packaging/seed-demo-data.py --apply

Without --apply, prints what it would write. Re-running is idempotent:
the seed is deterministic (no random IDs except where the schema
requires them), so the same input produces the same output. Old state
in the data directory is overwritten.

The "homelab" is a realistic small-fleet setup: hypervisor,
NAS, firewall, DNS, reverse proxy, media server, git, monitoring,
plus a few agentless network devices. Every metric, package list, and
service status is fabricated. Hostnames use the ``.lab`` TLD which is
unallocated and won't collide with anything real.

RE-RUN IT ON A TIMER. The seed is a snapshot: ``last_seen``, the per-target
``checked_at`` values and the cadence markers are all stamped at "now", and
left alone the fleet ages past its own offline window (~30 minutes — see
``offline_missed_polls`` in build_config) and the demo becomes a wall of dead
hosts. install-demo.sh installs ``remotepower-demo-seed.timer`` for this, which
fires every 2 minutes. A cron entry works too:

    */5 * * * * www-data python3 /opt/remotepower/packaging/seed-demo-data.py --apply --quiet

The demo opens in the Pilot look with the B612 typeface. ``--look pilot --typeface b612`` write them as the instance's defaults (never a
lock, so a visitor can still choose). The seeder rewrites the whole configuration on every run, so a run without the flags takes the
defaults away again: give the timer or cron line the same flags, as install-demo.sh does. Without them nothing is written and the
instance is Classic with the system font, which is what the tests and the screenshots seed.
"""

import math as _math
import argparse
import base64
import datetime
import hashlib
import json
import math
import os
import random
import secrets
import sys
import time
from pathlib import Path


# ─── Configuration ────────────────────────────────────────────────────────────

# IMPORTANT: the default is the DEMO data dir, never production. Seeding writes
# fake data; pointing it at the live /var/lib/remotepower would clobber a real
# fleet. The guard below (_guard_demo_target) refuses to --apply into a dir that
# looks like production (real accounts present) or any non-empty dir that isn't
# explicitly marked as a demo dir.
DEFAULT_DATA_DIR = Path('/var/lib/remotepower-demo')

# v6.4.3: DERIVE the agent/server version from api.py instead of hardcoding it.
# It was pinned at '6.4.2' in three places, so the moment SERVER_VERSION moved
# to 6.4.3 every seeded host started raising a "stale agent version"
# Needs-Attention item — thirteen fabricated problems on the demo's own front
# page, which is the first thing anyone evaluating the product sees. Reading
# it means the seeder tracks every future bump on its own rather than being a
# fourth place somebody has to remember on the version-bump checklist.
def _current_version(default='6.4.3'):
    try:
        import re as _re
        src = (Path(__file__).resolve().parent.parent
               / 'server' / 'cgi-bin' / 'api.py').read_text()
        m = _re.search(r"^SERVER_VERSION\s*=\s*'([0-9]+\.[0-9]+\.[0-9]+)'", src, _re.M)
        return m.group(1) if m else default
    except Exception:
        return default


CURRENT_VERSION = _current_version()


def _older(version, minors_back):
    """A version `minors_back` minor releases behind, for the slice of the demo
    fleet that is out of date (so 'upgrade available' has something to point at).

    On a fresh major the minor is 0, so clamping at 0 collapsed every distance
    onto the same string: at 7.0.2 both _older(v, 0) and _older(v, 1) returned
    7.0.0 and the demo had one out-of-date cohort where it means to have two.
    Borrow from the major instead — 7.0.x minus one minor is 6.9.0, which is a
    version that reads as older to a viewer and to the version comparison the
    "upgrade available" affordance runs. Only a 0.x line has nothing to borrow
    from, and that clamps as before."""
    try:
        maj, mnr, _pat = (int(x) for x in version.split('.'))
    except Exception:
        return version
    for _ in range(max(0, int(minors_back))):
        if mnr > 0:
            mnr -= 1
        elif maj > 0:
            maj -= 1
            mnr = 9      # the highest minor a borrowed major plausibly reached
        else:
            break        # a 0.x line has nothing left to borrow from
    return f'{maj}.{mnr}.0'


_CGI_DIR = Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'


def _cadence_markers():
    """The config keys that say "this maintenance sweep already ran".

    A fresh seed left every one of them at 0, so the FIRST page load a visitor
    triggered found all ~73 sweeps overdue and ran them inline. They then
    probed the fabricated fleet: the 18 curated integration tiles (13 ok, 4
    warning, 1 critical) came back 18 critical / "Name or service not known"
    because .lab does not resolve, the monitor history got a row of errors on
    top of the curated series, and the SNMP poller reached the box the demo is
    installed on. ``RP_READ_ONLY=1`` does not stop this — the read-only gate
    returns early for GET, and the cadence runs on GETs.

    Stamping them at seed time makes the sweeps not-due, so what a visitor sees
    is what the seeder wrote.

    DERIVED, not listed. scheduler.py's CADENCE tuple is the registry of sweeps
    (a guardrail test already pins it equal to main()'s _safe block), and a
    sweep's marker is whatever key it writes back into CONFIG_FILE — either via
    ``_claim_cadence_slot('x', now)`` or a ``c['x'] = now`` inside its own
    ``_LockedUpdate(CONFIG_FILE)``. Reading those two idioms out of the source
    means a sweep added next release brings its marker along with it instead of
    waiting for somebody to notice the demo re-polling again.
    """
    import re as _re
    try:
        sched = (_CGI_DIR / 'scheduler.py').read_text()
        m = _re.search(r'^CADENCE = \(\n(.*?)^\)', sched, _re.S | _re.M)
        names = _re.findall(r"^\s*'([A-Za-z_][A-Za-z0-9_]*)',", m.group(1), _re.M)
        srcs = [p.read_text() for p in sorted(_CGI_DIR.glob('*_handlers.py'))]
        srcs.append((_CGI_DIR / 'api.py').read_text())
    except Exception:
        return []
    out = set()
    for name in names:
        body = None
        for src in srcs:
            hit = _re.search(r'^def %s\(.*?\n(.*?)(?=\n(?:@|def |class )|\Z)'
                             % _re.escape(name), src, _re.S | _re.M)
            if hit:
                body = hit.group(0)
                break
        if not body:
            continue
        out |= set(_re.findall(r"_claim_cadence_slot\(\s*'(last_[a-z0-9_]+)'", body))
        # `with _LockedUpdate(CONFIG_FILE) as c:` … `c['last_x'] = now`. Both
        # spellings of the helper are in use (_LockedUpdate / _locked_update).
        for var in set(_re.findall(
                r"_[Ll]ocked_?[Uu]pdate\(\s*(?:A\.)?CONFIG_FILE\s*\)\s*as\s+(\w+)", body)):
            out |= set(_re.findall(r"\b%s\[\s*'(last_[a-z0-9_]+)'\s*\]\s*="
                                   % _re.escape(var), body))
    return sorted(out)


# The dir actually being seeded this run. main() updates this from --data-dir
# before calling the builders, so path-bearing config (backup_path) points into
# the demo data dir rather than at the production install.
TARGET_DIR = DEFAULT_DATA_DIR

# The look and the typeface the seeded instance offers by default (Settings > Branding; a person's own choice still wins). Classic
# with the system font is the product's own default and what the tests and the pictures were measured on, so a seed keeps it unless
# asked: install-demo.sh asks for Pilot and B612 with --look and --typeface, which is what the public demo shows.
# One directory is asked for without a flag: the demo's own (DEFAULT_DATA_DIR). The seeder rewrites the whole configuration on every
# run, the demo is re-seeded by a timer unit written when it was installed, and a unit written before the two flags existed runs
# the seeder without them, so such a demo stayed on Classic for good (the sign-in page read "look": "" from /api/public-info). A
# directory the tests, the screenshots or a developer chose is never the demo's own, so those seeds are still what they were.
DEMO_LOOK = 'classic'
DEMO_TYPEFACE = 'system'


def resolve_look(look, typeface, target):
    """The (look, typeface) a seed of `target` writes: what --look and --typeface asked for, and for the demo's own directory without them
    the new look and typeface, everywhere else the product's own. A person who wants the demo on Classic says so (--classic of the
    installer passes `--look classic --typeface system`)."""
    try:
        own = Path(target).resolve() == Path(DEFAULT_DATA_DIR).resolve()
    except OSError:
        own = False
    return look or ('pilot' if own else 'classic'), typeface or ('b612' if own else 'system')

# A dir is treated as a sanctioned demo target if it contains this marker file.
# The script drops it automatically after a successful seed of an empty dir, so
# cron re-seeds keep working; install-demo.sh can also pre-create it.
DEMO_MARKER = '.rp-demo-marker'

# Canonical production data dir(s) — never seed these.
PROTECTED_DATA_DIRS = {'/var/lib/remotepower'}

# Accounts the seed itself creates — their presence does NOT make a dir "real".
# Bug fix: 'finance' (the read-only billing login, build_users()) was added
# after this set and never added here — every re-seed after the first was
# refused ("contains real (non-demo) account: finance"), silently breaking
# the documented cron re-seed workflow.
_DEMO_ACCOUNTS = {'demo', 'alice', 'bob', 'finance'}


def _guard_demo_target(target, override=False):
    """Decide whether it is safe to --apply (write fake data) into `target`.

    Returns (ok: bool, reason: str). Blocks, in order:
      1. A canonical production path (e.g. /var/lib/remotepower).
      2. A dir whose users.json holds any non-demo account (real fleet).
      3. A non-empty dir with no .rp-demo-marker (ambiguous — refuse).
    `override=True` (undocumented flag) bypasses 1 & 3 but NEVER 2.
    """
    try:
        resolved = str(target.resolve())
    except Exception:
        resolved = str(target)

    prod_path = resolved in PROTECTED_DATA_DIRS

    # 2. Real accounts present → always block, even with override or a marker.
    # A never-used default admin (must_change_password=True) does NOT count:
    # the app auto-creates exactly that the first time the demo vhost serves a
    # request, and refusing to seed because of it would make a fresh demo
    # instance un-seedable. A *real* admin (password changed, so no
    # must_change_password flag) still blocks — that's the production guard.
    users = target / 'users.json'
    # Path.exists() itself can raise PermissionError (Python 3.12+) when the
    # target is a real, restrictive install dir (mode 0700 owned by another
    # user) that we can't even stat — so guard the stat, not just the read.
    try:
        users_exist = users.exists()
    except OSError:
        users_exist = None
    if users_exist:
        try:
            udata = json.loads(users.read_text() or '{}')
            real = sorted(
                n for n, u in (udata or {}).items()
                if n not in _DEMO_ACCOUNTS
                and not (isinstance(u, dict) and u.get('must_change_password'))
            )
            if real:
                return (False,
                        f"{users} contains real (non-demo) account(s): "
                        f"{', '.join(real)}. This looks like a PRODUCTION data "
                        f"dir — refusing to overwrite it with fake data.")
        except (ValueError, OSError):
            return (False, f"{users} exists but is unreadable — refusing to "
                           f"risk overwriting a real data dir.")
    elif users_exist is None and not prod_path:
        # Can't even stat the dir (inaccessible install, e.g. www-data:0600), and
        # it isn't a known production path we can name — refuse rather than crash
        # or risk it. Almost always this just means the seeder is running as the
        # wrong user: the demo dir is owned by the server user, so run as root
        # (safe — the guard still re-checks the accounts, and --apply chowns the
        # seeded files back to the dir's owner so the server can read them).
        _self = os.path.basename(sys.argv[0]) or 'seed-demo-data.py'
        return (False,
                f"{users} is present but this process can't read it — the demo "
                f"dir is likely owned by the server user (e.g. www-data, mode "
                f"0600). Re-run as root so it can verify the dir and seed it:  "
                f"sudo python3 {_self} --data-dir {target} --apply")

    if override:
        return (True, 'override')

    # 1. Canonical production path.
    if prod_path:
        return (False,
                f"{resolved} is the production data dir. Seed the demo dir "
                f"instead (default {DEFAULT_DATA_DIR}), or pass --data-dir.")

    # 3. Non-empty, unmarked dir.
    has_marker = (target / DEMO_MARKER).exists()
    existing = list(target.glob('*.json')) if target.exists() else []
    if existing and not has_marker:
        return (False,
                f"{resolved} is not empty and has no {DEMO_MARKER}. If this is "
                f"really your demo dir, run:  touch {target}/{DEMO_MARKER}  and "
                f"re-run. Otherwise pass --data-dir to point at the demo dir.")

    return (True, 'ok')

# Devices are listed in dependency order — agentless network gear first
# so the agented hosts can reference them in connected_to.
FAKE_DEVICES = [
    # Agentless — switches, APs
    {'id': 'sw01', 'name': 'switch-core',  'os': 'JunOS',   'ip': '10.0.0.1',  'mac': '02:00:5e:00:01:01', 'group': 'network', 'tags': ['switch', 'core'],  'agentless': True, 'connected_to': ''},
    {'id': 'sw02', 'name': 'switch-rack',  'os': 'UniFi',   'ip': '10.0.0.2',  'mac': '02:00:5e:00:01:02', 'group': 'network', 'tags': ['switch'],          'agentless': True, 'connected_to': 'sw01'},
    {'id': 'ap01', 'name': 'ap-living',    'os': 'UniFi',   'ip': '10.0.0.10', 'mac': '02:00:5e:00:01:10', 'group': 'network', 'tags': ['ap', 'wifi'],      'agentless': True, 'connected_to': 'sw01'},
    {'id': 'ap02', 'name': 'ap-office',    'os': 'UniFi',   'ip': '10.0.0.11', 'mac': '02:00:5e:00:01:11', 'group': 'network', 'tags': ['ap', 'wifi'],      'agentless': True, 'connected_to': 'sw01'},

    # Agented hosts
    {'id': 'pmx01', 'name': 'proxmox.lab',       'os': 'Debian 12',           'ip': '10.0.1.10', 'mac': '52:54:00:11:01:10', 'group': 'infra',   'tags': ['hypervisor', 'critical'],   'agentless': False, 'connected_to': 'sw02'},
    {'id': 'tnas',  'name': 'truenas.lab',       'os': 'Debian 12',           'ip': '10.0.1.20', 'mac': '52:54:00:11:01:20', 'group': 'storage', 'tags': ['nas', 'critical', 'backup'], 'agentless': False, 'connected_to': 'sw02'},
    {'id': 'fw01',  'name': 'opnsense.lab',      'os': 'Debian 12',           'ip': '10.0.0.254','mac': '52:54:00:11:00:fe', 'group': 'network', 'tags': ['firewall', 'critical'],     'agentless': False, 'connected_to': 'sw01'},
    {'id': 'pi1',   'name': 'pihole.lab',        'os': 'Raspberry Pi OS',     'ip': '10.0.2.10', 'mac': '52:54:00:11:02:10', 'group': 'services','tags': ['dns', 'pi'],                'agentless': False, 'connected_to': 'sw02'},
    {'id': 'ng01',  'name': 'nginx.lab',         'os': 'Ubuntu 24.04 LTS',    'ip': '10.0.2.20', 'mac': '52:54:00:11:02:20', 'group': 'services','tags': ['web', 'proxy'],             'agentless': False, 'connected_to': 'sw02'},
    {'id': 'jf01',  'name': 'jellyfin.lab',      'os': 'Ubuntu 24.04 LTS',    'ip': '10.0.2.30', 'mac': '52:54:00:11:02:30', 'group': 'media',   'tags': ['media', 'streaming'],       'agentless': False, 'connected_to': 'sw02'},
    {'id': 'gt01',  'name': 'gitea.lab',         'os': 'Debian 12',           'ip': '10.0.2.40', 'mac': '52:54:00:11:02:40', 'group': 'services','tags': ['git', 'dev'],               'agentless': False, 'connected_to': 'sw02'},
    {'id': 'ha01',  'name': 'home-assistant.lab','os': 'Alpine 3.23',         'ip': '10.0.2.50', 'mac': '52:54:00:11:02:50', 'group': 'services','tags': ['home', 'iot'],              'agentless': False, 'connected_to': 'sw02'},
    {'id': 'nc01',  'name': 'nextcloud.lab',     'os': 'Ubuntu 24.04 LTS',    'ip': '10.0.2.60', 'mac': '52:54:00:11:02:60', 'group': 'services','tags': ['files', 'cloud'],           'agentless': False, 'connected_to': 'sw02'},
    {'id': 'vw01',  'name': 'vaultwarden.lab',   'os': 'Alpine 3.23',         'ip': '10.0.2.70', 'mac': '52:54:00:11:02:70', 'group': 'services','tags': ['secrets'],                  'agentless': False, 'connected_to': 'sw02'},
    {'id': 'pr01',  'name': 'prometheus.lab',    'os': 'Debian 12',           'ip': '10.0.2.80', 'mac': '52:54:00:11:02:80', 'group': 'monitoring','tags': ['metrics', 'grafana'],     'agentless': False, 'connected_to': 'sw02'},
    {'id': 'bk01',  'name': 'backup.lab',        'os': 'Debian 12',           'ip': '10.0.2.90', 'mac': '52:54:00:11:02:90', 'group': 'storage', 'tags': ['backup', 'restic'],         'agentless': False, 'connected_to': 'sw02'},
    # v6.4.1: the demo had ZERO Windows and ZERO macOS hosts, so every
    # cross-platform surface built over the last three releases — win_posture,
    # mac_posture, the laptop signals (chassis/battery/uptime_seconds), launchd
    # services — rendered empty in the demo even though the code shipped. One
    # of each, and both are laptops so the chassis/battery path is exercised.
    {'id': 'wks01', 'name': 'design-win11',      'os': 'Windows 11 Pro 24H2', 'ip': '10.0.3.10', 'mac': '52:54:00:11:03:10', 'group': 'workstations', 'tags': ['laptop', 'windows'], 'agentless': False, 'connected_to': 'sw02'},
    {'id': 'mbp01', 'name': 'mette-macbook',     'os': 'macOS 15.2',          'ip': '10.0.3.20', 'mac': '52:54:00:11:03:20', 'group': 'workstations', 'tags': ['laptop', 'macos'],   'agentless': False, 'connected_to': 'ap02'},
]


def now() -> int:
    return int(time.time())


def _seeded_random(*key) -> random.Random:
    """Per-device deterministic randomness — same device → same metrics
    every run, so the demo doesn't visibly thrash on each cron tick.
    But ``last_seen`` and timestamps still update from real ``time.time()``,
    so freshness looks correct."""
    h = hashlib.sha256(repr(key).encode()).hexdigest()
    return random.Random(int(h[:16], 16))


def _stable_id(*key, length=8) -> str:
    """A stable token-shaped id derived from ``key`` — shaped like the
    ``secrets.token_urlsafe(8)`` ids the API mints, but deterministic so
    re-running the seeder doesn't churn ids on every cron tick.

    api.py mints these with ``secrets.token_urlsafe(8)``; for demo data we
    want idempotency, so we hash the key into the same alphabet instead."""
    alphabet = ('abcdefghijklmnopqrstuvwxyz'
                'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_')
    h = hashlib.sha256(('id|' + repr(key)).encode()).digest()
    return ''.join(alphabet[b % len(alphabet)] for b in h[:length])


def _stable_hex(*key, nbytes=6) -> str:
    """Stable hex id (deterministic analogue of ``os.urandom(n).hex()``)."""
    h = hashlib.sha256(('hex|' + repr(key)).encode()).hexdigest()
    return h[:nbytes * 2]


def _iso_in_days(days: int) -> str:
    """ISO YYYY-MM-DD date `days` from today (negative = past)."""
    d = datetime.date.today() + datetime.timedelta(days=days)
    return d.isoformat()


# ─── Sites (v3.5.0) ─────────────────────────────────────────────────────────
# A small hosting company runs three sites. IDs are stable (deterministic)
# so device→site links stay valid across re-seeds. build_sites() emits the
# site records; SITE_OF maps a device id to its site for build_devices().

SITE_HQ   = _stable_id('site', 'hq-copenhagen')
SITE_DC   = _stable_id('site', 'dc-frankfurt')
SITE_EDGE = _stable_id('site', 'edge-london')

# v6.1.0 coverage fill: rack ids, referenced by both build_cmdb() (rack_id on
# each placed asset) and build_racks() (the rack records themselves).
RACK_DC = _stable_id('rack', 'dc-frankfurt-r1')
RACK_HQ = _stable_id('rack', 'hq-copenhagen-r1')

SITE_OF = {
    # Frankfurt DC — the heavy iron lives here.
    'pmx01': SITE_DC, 'tnas': SITE_DC, 'bk01': SITE_DC, 'pr01': SITE_DC,
    'sw02': SITE_DC,
    # Copenhagen HQ — office network + internal services.
    'fw01': SITE_HQ, 'sw01': SITE_HQ, 'ap01': SITE_HQ, 'ap02': SITE_HQ,
    'pi1': SITE_HQ, 'gt01': SITE_HQ, 'ha01': SITE_HQ, 'vw01': SITE_HQ,
    # London edge — public-facing web tier.
    'ng01': SITE_EDGE, 'jf01': SITE_EDGE, 'nc01': SITE_EDGE,
    # 8.0.2: the two laptops work at the head office, so what their agents report (extensions, SQL Server, Windows Update) names a site like the rest
    'wks01': SITE_HQ, 'mbp01': SITE_HQ,
}


# ─── State builders ───────────────────────────────────────────────────────────


def _demo_dashboard_sets():
    """8.0.0: two named Home layouts for each demo account, so the switcher next to Customize shows and a visitor can look at them. They are the lists of the
    Security and Patching ready-made layouts of the Customize panel (app-dashsets.js `_DASH_PRESETS`, held to the widget list by test_dashboard_sets_prefs). The
    layout in use stays the account's own, so Home opens as before. The demo is read-only, so a visitor's choice lasts until the page is reloaded."""
    return [
        {'id': 'security', 'name': 'Security',
         'w': ['heatmap', 'attseverity', 'alertsev', 'crittotal', 'cves', 'bruteforce', 'threatintel', 'traffic', 'newswatch', 'worldports', 'newports', 'fwchanges', 'sshkeys', 'tls', 'drift',
               'atttop', 'tickets']},
        {'id': 'patching', 'name': 'Patching',
         'w': ['patchpct', 'updatestotal', 'updates', 'rebootreq', 'crittotal', 'cves', 'versionskew', 'agentver', 'os', 'maintenance', 'atttop']},
    ]


def build_users() -> dict:
    """One demo user, viewer role, password 'demo'.

    Anyone reaching the demo URL can log in. Viewer role is harmless —
    the read-only mode env var blocks mutations regardless of role, but
    starting with viewer keeps "what an admin would see vs not see"
    realistic for visitors.

    bcrypt hash for 'demo' — generated once and frozen here so the seed
    script is deterministic. (Anyone reading this source can derive the
    hash, but that doesn't matter; the demo is intentionally public.)
    """
    # bcrypt('demo') — pre-computed once and frozen so the seed is
    # deterministic. Shared by all demo accounts (the demo is intentionally
    # public; read-only mode blocks mutations regardless of role).
    demo_hash = '$2b$12$xl8rH.3CU0lHsH631ECiq.GKw8lff3GEaqKSOt5YCTm9pxunnG7RW'
    return {
        'demo': {
            'role': 'viewer',
            'password_hash': demo_hash,
            'totp_secret':   '',
            'created_at':    now() - 86400 * 30,
            'ui_prefs':      {'dashboard_sets': _demo_dashboard_sets()},
        },
        # v3.7.0 maker-checker needs two distinct admins so the approve flow
        # demos: self-approval is blocked, so alice's request must be approved
        # by bob (or vice-versa). Both share the 'demo' password.
        'alice': {
            'role': 'admin',
            'password_hash': demo_hash,
            'totp_secret':   '',
            'created_at':    now() - 86400 * 120,
            'ui_prefs':      {'dashboard_sets': _demo_dashboard_sets()},
            'sshgw_keys':    [_demo_sshgw_key('alice', 'laptop', 40, 1)],
        },
        'bob': {
            'role': 'admin',
            'password_hash': demo_hash,
            'totp_secret':   '',
            'created_at':    now() - 86400 * 90,
            'ui_prefs':      {'team': 'Infrastructure', 'dashboard_sets': _demo_dashboard_sets()},
            'sshgw_keys':    [_demo_sshgw_key('bob', 'laptop', 20, 5)],
        },
        # v5.4.0 — the Billing / invoices / worksheet pages are admin/finance
        # only by design (viewers get a 403). So the demo ships a dedicated
        # read-only 'finance' login (password 'demo') that CAN see billing —
        # otherwise the newly-seeded billing data would be invisible to visitors.
        'finance': {
            'role': 'finance',
            'password_hash': demo_hash,
            'totp_secret':   '',
            'created_at':    now() - 86400 * 60,
        },
    }


# v7.4.3 (#49): per-disk I/O for the hosts that carry disks (the same hosts and device names as
# build_hardware). tnas /dev/sdc is the failing drive, so it is the busy, slow one.
_DEMO_DISK_IO = {
    'tnas':  [('sda', 7), ('sdb', 6), ('sdc', 94), ('sdd', 8)],
    'pmx01': [('nvme0n1', 21)],
    'nc01':  [('sda', 12)],
    'bk01':  [('sda', 3), ('sdb', 3)],
    'gt01':  [('sda', 9)],
}


def _demo_disk_io(dev_id):
    """The rows sysinfo.disk_io holds for this host, in the shape collect_disk_io reports. A drawn
    stream of its own, so adding this leaves every other seeded value where it was."""
    rng = _seeded_random('diskio', dev_id)
    rows = []
    for disk, busy in _DEMO_DISK_IO.get(dev_id, []):
        slow = busy >= 80
        rows.append({
            'dev': disk, 'busy_pct': float(busy),
            'read_mbs': round(busy * rng.uniform(0.2, 1.4), 2),
            'write_mbs': round(busy * rng.uniform(0.1, 0.9), 2),
            'riops': round(busy * rng.uniform(1.0, 5.0), 1),
            'wiops': round(busy * rng.uniform(0.5, 3.0), 1),
            'await_ms': round(rng.uniform(25.0, 60.0) if slow else rng.uniform(0.6, 6.0), 1),
        })
    return rows


# v7.4.5 (#55): the hosts of the demo that carry the "treat as internal" switch.
_DEMO_INTERNAL_HOSTS = ('jf01', 'nc01')


# 8.0.0: the monitor types the Linux agent's and the satellite's own probe engine run. The same list as host_probe_handlers.known_types(), which
# tests/test_v800_seeder_capabilities.py compares it with, so a type added there is added here.
_AGENT_PROBE_TYPES = ('tcp', 'http', 'ping', 'smtp', 'imap', 'ssh', 'ntp')

# 8.0.0: what each Linux agent says its host runs (sysinfo.discovered): (app id from server/cgi-bin/app_catalog.py, port, scope, the signs that found it, container). A Linux agent
# sends the key on every check-in, an empty list when it found nothing, so a host not named here says nothing was found. tests/test_v800_seeder_capabilities.py reads each row
# through the catalog's own cleaner. The demo's integrations and monitors cover most of these (Jellyfin, Pi-hole, Home Assistant, Nextcloud, Gitea's two monitors), which
# leaves Gitea, Vaultwarden, Syncthing and node_exporter for "Found on your hosts" and a few ports for the Monitor button.
_DEMO_APPS = {
    'pi1': (('pihole', 80, 'lan', ('process', 'unit', 'port'), ''),),
    'ng01': (('nginx', 80, 'world', ('process', 'unit', 'port'), ''), ('npm', 81, 'lan', ('container', 'port'), 'npm')),
    'jf01': (('jellyfin', 8096, 'lan', ('process', 'unit', 'port'), ''), ('sonarr', 8989, 'lan', ('container', 'port'), 'sonarr'),
             ('radarr', 7878, 'lan', ('container', 'port'), 'radarr'), ('prowlarr', 9696, 'lan', ('container', 'port'), 'prowlarr'),
             ('bazarr', 6767, 'lan', ('container', 'port'), 'bazarr'), ('qbittorrent', 8080, 'lan', ('container', 'port'), 'qbittorrent')),
    'gt01': (('gitea', 3000, 'lan', ('process', 'unit', 'port'), ''), ('postgres', 5432, 'local', ('process', 'port'), '')),
    'ha01': (('homeassistant', 8123, 'lan', ('container', 'port'), 'homeassistant'),),
    'nc01': (('nextcloud', 80, 'lan', ('container', 'port'), 'nextcloud'), ('mariadb', 3306, 'local', ('process', 'port'), ''),
             ('redis', 6379, 'local', ('process', 'unit', 'port'), '')),
    'vw01': (('vaultwarden', 80, 'lan', ('process', 'unit', 'port'), ''), ('redis', 6379, 'local', ('process', 'port'), '')),
    'pr01': (('prometheus', 9090, 'lan', ('process', 'unit', 'port'), ''), ('grafana', 3000, 'lan', ('process', 'unit', 'port'), ''),
             ('node_exporter', 9100, 'lan', ('process', 'unit', 'port'), '')),
    'tnas': (('syncthing', 8384, 'lan', ('unit', 'port'), ''), ('samba', 445, 'lan', ('process', 'unit', 'port'), '')),
}


def _demo_enrich_sysinfo(dev, rng, si):
    """v3.11–v3.13 device-drawer / Exposure / Storage demo data, added in place.

    Populates the signals that drive the newer per-device cards so the demo
    actually shows them: access watch (recent logins), systemd timers, listening
    ports with world/lan/local scope, per-host storage/RAID health, and the
    firewall posture + drift fingerprint."""

    # ── v6.4.3: the signals this release shipped. Without them the demo shows
    # the FEATURES (a Checks row, a compliance control, a RAG answer) with no
    # data behind them, which is the worst of both — the page renders, the
    # empty state does not explain why, and a reviewer concludes the feature is
    # broken rather than unseeded.
    # Exclude the non-Linux platforms rather than enumerate the Linux ones:
    # the seeded fleet runs "Raspberry Pi OS" and "Alpine 3.23", neither of
    # which starts with a distro name an allowlist would think to include. A
    # first version allowlisted debian/ubuntu/... and silently skipped the Pi
    # and both Alpine boxes — the exact hosts these signals are interesting on.
    _osl = (dev.get('os') or '').lower()
    _linux = not any(x in _osl for x in ('windows', 'macos', 'junos', 'unifi'))
    if _linux and not dev.get('agentless'):
        # Disk encryption at rest. One host UNENCRYPTED so the
        # compliance control has a real finding and the Advisory has something
        # to rank — an all-green demo teaches nothing.
        _enc = dev['id'] != 'bk01'
        si['disk_encryption'] = {
            'encrypted': _enc,
            # Each entry is {dm, name, type}; a bare string was skipped by
            # the sanitizer's isinstance(dict) filter and the list came out
            # empty, so an encrypted host showed no crypt devices.
            'crypt_devices': ([{'dm': 'dm-0', 'name': 'luks-root',
                                'type': 'LUKS2'}] if _enc else []),
            'encrypted_mounts': (['/', '/var'] if _enc else []),
        }
        # Platform health. The Pi gets a real under-voltage condition; the
        # rack hosts report fans; the laptop reports wifi.
        _ph = {}
        if dev.get('id') == 'pi1':
            # The agent decodes the Pi's get_throttled bits into flags; a
            # `status` string was never one of them, so the drawer's "Platform
            # throttling" row — which reads the flags — showed nothing here.
            # 0x50005: under-voltage and throttling, both now and since boot.
            _ph['throttle'] = {'undervolt_now': True, 'throttled_now': True,
                               'freq_capped_now': False, 'soft_temp_now': False,
                               'undervolt_since_boot': True,
                               'throttled_since_boot': True,
                               'freq_capped_since_boot': False,
                               'soft_temp_since_boot': False,
                               'raw': '0x50005'}
        elif dev.get('id') in ('ha01', 'vw01'):   # the two Alpine boxes are wifi-attached in this demo
            # /proc/net/wireless gives one row per interface, so the agent
            # sends a LIST of {iface, link, level_dbm, noise_dbm}. A single dict
            # with ssid/signal_dbm/link_quality was dropped by the sanitizer
            # (which requires a list) and would have rendered nothing anyway —
            # the drawer reads level_dbm and noise_dbm to show SNR.
            _ph['wifi'] = [{'iface': 'wlan0',
                            'link': float(rng.randint(48, 68)),
                            'level_dbm': float(-rng.randint(45, 78)),
                            'noise_dbm': float(-rng.randint(88, 96))}]
        else:
            _ph['fans'] = [{'name': n, 'rpm': rng.randint(1800, 4200)}
                           for n in ('cpu', 'chassis')[:rng.randint(1, 2)]]
            _ph['governor'] = rng.choice(['performance', 'powersave', 'schedutil'])
        if _ph:
            si['platform_health'] = _ph
        # Integrity Guard + canary. One host has a tripped canary so the
        # security surfaces are not uniformly clean.
        # SHAPES MATCH THE AGENT, and that is checked — see
        # tests/test_v702_seeder_shapes.py, which pushes every seeded sysinfo
        # through the real heartbeat and fails on any key the sanitizer drops.
        # Both of these used to be invented: canary_status was a dict when the
        # agent sends a LIST of per-path arm records, and guard_quarantine
        # carried path/at when the ledger uses id/orig/check/ts. The sanitizer
        # dropped the first outright and blanked the second into empty rows, so
        # the demo showed nothing on two security surfaces and every rendered
        # gate measured that nothing.
        if dev.get('id') == 'ng01':
            si['canary_status'] = [
                {'path': '/srv/.backup-key.pem', 'state': 'failed',
                 'detail': 'modified 90 minutes ago'},
                {'path': '/home/alice/Documents/passwords.txt',
                 'state': 'armed', 'detail': ''},
            ]
            si['guard_quarantine'] = [
                {'id': 'gq-' + str(now() - 5600),
                 'orig': '/usr/local/bin/.hidden-miner',
                 'check': 'suid-in-usr-local', 'ts': now() - 5600},
            ]
        else:
            si['canary_status'] = [
                {'path': '/srv/.backup-key.pem', 'state': 'armed', 'detail': ''},
            ]
        si['logged_in'] = rng.sample(['alice', 'bob', 'deploy', 'root'],
                                     rng.randint(1, 2))
        # zram is a LIST of per-device stats (the agent reads /sys/block/zram*),
        # not a bool — a bool was dropped whole.
        si['zram'] = ([{'name': 'zram0', 'total_bytes': 2 * 1024**3,
                        'orig_bytes': 1_400_000_000,
                        'compr_bytes': 470_000_000,
                        'used_bytes': 512_000_000}]
                      if dev.get('id') in ('pi1', 'ha01') else [])
    tags = dev.get('tags') or []
    # ── v6.4.1: platform-specific posture + laptop signals ──
    # The demo had no Windows or macOS host at all, so win_posture,
    # mac_posture and the laptop signals rendered empty everywhere despite
    # shipping. Field names and record shapes are meant to match what the agents
    # send — and as of v7.0.2 that is measured rather than asserted here, by
    # tests/test_v702_seeder_shapes.py. When this comment was written it was
    # true of these fields and false of eight others.
    _os = (dev.get('os') or '').lower()
    if 'windows' in _os:
        si['win_posture'] = {
            'tamper_protection': True, 'secure_boot': True,
            'uac_enabled': True, 'pending_reboot': True,
            'defender_realtime': True,
            # v6.4.2: the real Windows agent sends bitlocker as a LIST of
            # {mount,status} volumes, not a string — a string was silently
            # skipped by the win_bitlocker check and the encryption risk factor.
            # Vary status so the demo shows both the check and the risk firing.
            'bitlocker': [{'mount': 'C:',
                           'status': rng.choice(['On', 'On', 'Off'])}],
            # v7.3.0: the shapes the Windows agent sends for the other two of the
            # three cross-platform posture facts (a {name, enabled} per profile,
            # and the Windows Update service's status and start type). Without
            # them every Windows row in the Data Explorer and the Fleet Query
            # facets answered "never reported". No rng draw here, so the rest of
            # the seeded fleet is unchanged. wuauserv is trigger-start: Stopped
            # with a Manual start type is the healthy idle state.
            'firewall': [
                {'name': 'Domain', 'enabled': True},
                {'name': 'Private', 'enabled': True},
                {'name': 'Public',
                 'enabled': sum(map(ord, str(dev.get('id') or ''))) % 4 != 0}],
            'wu_service': 'Stopped', 'wu_start': 'Manual',
        }
    elif 'macos' in _os:
        si['mac_posture'] = {
            # v6.4.2: vary FileVault so the encryption-at-rest checks, the
            # encryption_off risk factor and the PCI 3.5.1 / HIPAA 164.312(a)(2)(iv)
            # compliance controls have a host to flag in the demo.
            'filevault': rng.choice([True, True, False]),
            'firewall': True, 'gatekeeper': True,
            'sip': True, 'auto_security_update': False,
        }
    if 'laptop' in tags:
        # chassis drives the longer offline grace; battery drives the
        # health alert, the drawer card and the hardware RAG line.
        si['chassis'] = 'laptop'
        _health = rng.choice([94, 88, 79, 72])
        si['battery'] = [{
            'name': 'InternalBattery',
            'percent': rng.randint(38, 99),
            'status': rng.choice(['Discharging', 'Charging', 'Full']),
            'cycles': rng.randint(120, 780),
            'health_pct': _health,
        }]
    si.setdefault('uptime_seconds', rng.randint(3600, 86400 * 40))
    # ── access watch: recent logins + distinct source IPs ──
    _users = rng.sample(['ops', 'root', 'deploy', 'ansible', 'admin'],
                        k=rng.randint(1, 3))
    _srcs = rng.sample(['192.168.1.50', '10.0.0.12', '198.51.100.23',
                        '203.0.113.57', '172.19.0.1', '192.168.2.21'],
                       k=rng.randint(1, 4))
    si['auth'] = {
        # v7.0.2: `ts` was missing, so every seeded login rendered with no time
        # and the auth_new_source check had nothing to age.
        'recent_logins': [{'user': rng.choice(_users), 'source': rng.choice(_srcs),
                           'ts': now() - rng.randint(300, 86_400 * 3)}
                          for _ in range(rng.randint(2, 8))],
        'sources': _srcs,
    }
    # ── systemd timers (some failed on a couple of hosts) ──
    _timers = [('apt-daily.timer', 'apt-daily.service'),
               ('logrotate.timer', 'logrotate.service'),
               ('fstrim.timer', 'fstrim.service'),
               ('certbot.timer', 'certbot.service'),
               ('backup-nightly.timer', 'backup-nightly.service')]
    si['timers'] = [{'unit': u, 'activates': a,
                     'failed': (dev['id'] in ('jf01', 'nc01') and u == 'backup-nightly.timer')}
                    for u, a in rng.sample(_timers, k=rng.randint(3, len(_timers)))]
    # ── listening ports with bind address + scope (Exposure) ──
    _catalog = [('tcp', 22, 'sshd', '0.0.0.0', 'world'),
                ('tcp', 443, 'nginx', '0.0.0.0', 'world'),
                ('tcp', 80, 'nginx', '0.0.0.0', 'world'),
                ('tcp', 53, 'systemd-resolve', '127.0.0.53', 'local'),
                ('udp', 53, 'AdGuardHome', '10.0.0.2', 'lan'),
                ('tcp', 3306, 'mysqld', '127.0.0.1', 'local'),
                ('tcp', 8006, 'pveproxy', '0.0.0.0', 'world'),
                ('tcp', 9090, 'prometheus', '10.0.0.5', 'lan'),
                ('tcp', 5432, 'postgres', '127.0.0.1', 'local')]
    si['listening_ports'] = [{'proto': p, 'port': port, 'process': proc,
                              'addr': addr, 'scope': scope}
                             for p, port, proc, addr, scope in
                             rng.sample(_catalog, k=rng.randint(4, len(_catalog)))]
    # v7.4.5 (#55): two hosts an operator marked internal, stored as the heartbeat stores them (the test of
    # the seeder's shapes holds them to server/cgi-bin/exposure_scope.py). jf01 has private addresses only,
    # so its wildcard sockets are graded lan and marked assumed. nc01 also has a public address: the mark
    # does not hold, its sockets stay world, and the Exposure page says why. Every other host leaves the
    # switch off and reports no addresses, like an agent from before 7.4.6.
    if dev['id'] in _DEMO_INTERNAL_HOSTS:
        _have = {(r['proto'], r['port']) for r in si['listening_ports']}
        for _pr, _po, _proc in (('tcp', 443, 'nginx'), ('tcp', 8080, 'docker-proxy')):
            if (_pr, _po) not in _have:
                si['listening_ports'].append({'proto': _pr, 'port': _po, 'process': _proc,
                                              'addr': '0.0.0.0', 'scope': 'world'})
        if dev['id'] == 'jf01':
            si['host_addresses'] = [dev['ip'], '172.17.0.1']
            for _row in si['listening_ports']:
                if _row['scope'] == 'world':
                    _row['scope'] = 'lan'
                    _row['assumed'] = True
        else:
            si['host_addresses'] = [dev['ip'], '203.0.113.40']
    # ── per-host storage / RAID health (storage / nas / backup hosts) ──
    if any(t in tags for t in ('storage', 'nas', 'backup')):
        si['storage_health'] = [
            {'name': 'tank', 'kind': 'zfs',
             'state': rng.choice(['ONLINE', 'ONLINE', 'DEGRADED']),
             'capacity': rng.randint(55, 92),
             'last_snapshot': now() - 5400,          # 7.5.0: the Storage page shows it; recent, so no stale-snapshot alert opens
             'scrub': rng.choice(['scrub repaired 0B', 'none requested',
                                  'scrub in progress'])},
            {'name': 'md0', 'kind': 'mdadm',
             'state': rng.choice(['active', 'active', 'degraded']),
             'capacity': rng.randint(40, 80), 'scrub': ''},
            # btrfs carries a mountpoint so the Storage page's "Maintain…"
            # actions (scrub / balance / snapshots) have a target.
            {'name': 'btrfs:data', 'kind': 'btrfs', 'state': 'online',
             'mount': '/mnt/vault', 'capacity': rng.randint(45, 88), 'last_snapshot': now() - 3 * 3600},
        ]
        # 7.4.9: the ZFS cache and the datasets that hold the most space, as zfs_stats keeps them. Drawn from a
        # generator of its own so the draws above, and every host after this one, are unchanged.
        _zr = _seeded_random('zfs', dev['id'])
        _gib = 1024 ** 3
        _arc_max = 16 * _gib
        _arc_size = int(_arc_max * _zr.uniform(0.55, 0.98))
        _hits = _zr.randint(800_000_000, 4_000_000_000)
        _miss = int(_hits * _zr.uniform(0.02, 0.18))
        si['zfs_arc'] = {'size': _arc_size, 'c_min': _gib, 'c_max': _arc_max, 'hits': _hits, 'misses': _miss,
                         'l2_size': 0, 'l2_hits': 0, 'l2_misses': 0, 'mru_size': int(_arc_size * 0.4),
                         'mfu_size': int(_arc_size * 0.5), 'hit_ratio': round(_hits / (_hits + _miss), 4),
                         'fill_pct': round(_arc_size * 100.0 / _arc_max, 1)}
        _ds = []
        for _nm, _tb, _quota_tb, _snap_gb, _ratio in (
                ('tank/media', 5.4, 0, 120, 1.02), ('tank/backups', 1.88, 2.0, 640, 1.61),
                ('tank/vm', 1.1, 0, 310, 1.34), ('tank/photos', 0.82, 1.0, 40, 1.01),
                ('tank/docker', 0.34, 0, 12, 1.78), ('tank/home', 0.12, 0.5, 6, 1.52), ('tank', 0.004, 0, 0, 1.0)):
            _used = int(_tb * 1024 ** 4)
            _q = int(_quota_tb * 1024 ** 4)
            _ds.append({'name': _nm, 'used': _used, 'avail': int(2.6 * 1024 ** 4), 'refer': int(_used * 0.9), 'quota': _q,
                        'snap': _snap_gb * _gib, 'ratio': _ratio,
                        'quota_pct': round(_used * 100.0 / _q, 1) if _q else None})
        si['zfs_datasets'] = {'count': len(_ds) + 9, 'rows': _ds}
    # ── host firewall posture + drift fingerprint ──
    # v6.4.2: ~1 in 6 hosts has no active ruleset so the linux_firewall check,
    # the firewall_off fleet-query facet, the report posture section and PCI
    # 1.2.1 all have a host to flag in the demo. The rest are rule-bearing.
    _backend = rng.choice(['nftables', 'iptables', 'ufw'])
    _rules = 0 if rng.random() < 0.17 else rng.randint(4, 120)
    _active = _rules > 0
    if 'win_posture' not in si and 'mac_posture' not in si:     # a Linux block on a Windows or Mac host is one no agent sends
        si['firewall'] = {
            'active': _active,
            'backends': [{'name': _backend, 'present': True, 'active': _active,
                          'rules': _rules, 'policy': 'DROP' if _active else 'ACCEPT'}],
        }
    si['firewall_fp'] = {'backend': _backend, 'rules': _rules,
                         'fp': hashlib.sha256(
                             f"{dev['id']}|fw".encode()).hexdigest()[:16]}

    # ── v6.4.2: sshd hardening posture (Linux hosts — the linux_ssh_hardening
    # check, the ssh_weak fleet-query facet and the report posture section all
    # read sysinfo.ssh_config). Mostly hardened; ~1 in 5 intentionally weak so
    # every one of those surfaces has data to show in the demo. ──
    _os_l = str(dev.get('os', '')).lower()
    if 'windows' not in _os_l and 'macos' not in _os_l and 'mac os' not in _os_l:
        _ssh_weak = rng.random() < 0.2
        si['ssh_config'] = {
            'permit_root_login': 'yes' if _ssh_weak else rng.choice(
                ['no', 'prohibit-password']),
            'password_authentication': 'yes' if _ssh_weak else 'no',
            'permit_empty_passwords': 'no',
            'x11_forwarding': 'no',
            'source': 'sshd -T',
        }
        # 8.0.3: sshd's key exchange and the OpenSSH and OpenSSL versions (the post-quantum readiness view and the two
        # opt-in check rows). About a third of the hosts are on OpenSSH 10 / OpenSSL 3.5, the rest on the 22.04 versions. Taken from
        # the host id, not drawn, so every later draw of the host stays what it was.
        _pq = sum(map(ord, dev['id'])) % 3 == 0
        si['ssh_config']['openssh_version'] = '10.0p2' if _pq else '8.9p1'
        si['ssh_config']['kex_algorithms'] = (
            'mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256' if _pq
            else 'curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group16-sha512')
        si['openssl_version'] = '3.5.1' if _pq else '3.0.2'

    # ── v5.0.0: per-interface network throughput (Network Metrics page) ──
    # The agent reports rx/tx bits-per-second + lifetime totals per NIC; the
    # /api/network-metrics roll-up sums them. Busier roles push more traffic.
    _busy = 1.0
    if any(t in (dev.get('tags') or []) for t in ('proxy', 'web', 'media', 'streaming')):
        _busy = 6.0
    elif any(t in (dev.get('tags') or []) for t in ('nas', 'backup', 'storage')):
        _busy = 4.0
    _rx = int(rng.uniform(0.2, 3.0) * _busy * 1e6)   # ~0.2–18 Mbps
    _tx = int(rng.uniform(0.1, 2.0) * _busy * 1e6)
    si['network_io'] = [{
        'iface':    'eth0',
        'rx_bps':   _rx,
        'tx_bps':   _tx,
        'rx_total': _rx * rng.randint(50_000, 500_000),
        'tx_total': _tx * rng.randint(50_000, 500_000),
        # what the agent sends with each interface (errors and drops since the host booted) and the increase since the report before, which the server works out
        'rx_err': 0, 'tx_err': 0, 'rx_drop': 0, 'tx_drop': 0, 'err_delta': 0, 'errors_delta': 0, 'drops_delta': 0,
    }]
    if dev.get('id') in _DEMO_DISK_IO:
        si['disk_io'] = _demo_disk_io(dev['id'])
    _demo_unseeded_signals(dev, rng, si)


# v7.0.2: agent-side custom checks. The ids are what a device's
# sysinfo.custom_check_results is keyed by, so both come from here and can
# never disagree. Types are from checks.AGENT_CHECK_TYPES (evaluated on-host and
# reported back) plus one SERVER_CHECK_TYPES row, which the server evaluates and
# so has no agent result. Field names are what handle_custom_checks_save stores.
_DEMO_CUSTOM_CHECKS = [
    {'id': 'ck_00001', 'name': 'sshd_config present', 'type': 'file_present',
     'param': '/etc/ssh/sshd_config', 'target_kind': 'all', 'target': ''},
    {'id': 'ck_00002', 'name': 'Nightly backup stamp is fresh', 'type': 'job_fresh',
     'param': '/var/lib/restic/last-run.stamp', 'target_kind': 'tag',
     'target': 'backup', 'max_age_hours': 26},
    {'id': 'ck_00003', 'name': 'nginx error rate', 'type': 'log_errors',
     'param': 'error|Fatal', 'target_kind': 'host', 'target': 'ng01',
     'unit': 'nginx.service', 'window_min': 15, 'warn': 1, 'crit': 10},
    {'id': 'ck_00004', 'name': 'sshd is running', 'type': 'process',
     'param': 'sshd', 'target_kind': 'all', 'target': ''},
]

# Which seeded hosts report a result for each AGENT-evaluated check, and what.
# A check whose target_kind is 'all' is reported by every agented host; the
# scoped ones only by the hosts they target.
_DEMO_AGENT_CHECK_RESULTS = {
    'ck_00001': ('ok', '/etc/ssh/sshd_config present (mode 0644)'),
    'ck_00002': ('critical', 'last run 39h ago (limit 26h)'),
    'ck_00003': ('warning', '3 matching lines in the last 15 min (warn 1, crit 10)'),
}


def _demo_unseeded_signals(dev, rng, si):
    """The safe_si signals no seeded host carried.

    safe_si is the server's whitelist of agent telemetry — 56 keys — and the
    demo populated 33 of them. The other 23 are read by the drawer, the Checks
    engine, the Cron page, the Firewall page and the Data Explorer, so those
    surfaces rendered blank on every demo, and two of them — top_processes and
    mount_issues — are boxes the box-overflow rule explicitly caps, which means
    the rendered box-overflow gate had never once measured either.

    Every shape here is taken from the sanitizer block that persists it
    (api.py handle_heartbeat) and from the agent collector that produces it, not
    from what a consumer looks like it wants. Fields the sanitizer computes
    rather than copies (fail2ban's banned_count, packages' pkg_scan_ts) are left
    for it to compute.
    """
    dev_id = dev['id']
    tags = dev.get('tags') or []
    _osl = (dev.get('os') or '').lower()
    _is_win = 'windows' in _osl
    _is_mac = 'macos' in _osl
    _linux = not (_is_win or _is_mac)

    # ── signals every agent platform reports ────────────────────────────────
    # `uptime` is the human `uptime -p` string; uptime_seconds (already seeded)
    # is the sortable one. Keep the two consistent.
    _up_s = si.get('uptime_seconds') or rng.randint(3600, 86400 * 40)
    _d, _h = _up_s // 86400, (_up_s % 86400) // 3600
    si['uptime'] = ('up %d day%s, %d hour%s' % (_d, '' if _d == 1 else 's',
                                                _h, '' if _h == 1 else 's')
                    if _d else 'up %d hours' % _h)
    si['last_boot'] = now() - _up_s
    # platform.platform() — the full identifying string, not the OS label.
    if _is_win:
        si['platform'] = 'Windows-11-10.0.26100-SP0'
    elif _is_mac:
        si['platform'] = 'macOS-15.2-arm64-arm-64bit'
    else:
        si['platform'] = ('Linux-%s-x86_64-with-glibc2.39'
                          % (si.get('kernel') or '6.8.0-31-generic'))
    # Windows and macOS report psutil:False as an honest "my metrics are
    # limited"; the Linux agent ships with it.
    si['psutil'] = _linux
    # Observe-only agent. bk01 is the host the demo already marks as
    # mid-decommission, so it is the one that reads the fleet without acting.
    si['audit_mode'] = (dev_id == 'bk01')
    si['top_processes'] = _demo_top_processes(dev_id, rng)
    si['proc_names'] = sorted({p['name'] for p in si['top_processes']}
                              | {'systemd', 'sshd', 'cron', 'dbus-daemon',
                                 'rsyslogd', 'agetty', 'remotepower-agent'})
    # Two hosts want a reboot. reboot_reason is only persisted alongside it.
    _reboot = {'pmx01': 'kernel upgrade (6.1.0-21 -> 6.1.0-27)',      # 8.0.2: the kernel its hardware record and its package list say it has installed
               'nc01':  'libc6 upgrade'}
    si['reboot_required'] = dev_id in _reboot
    if dev_id in _reboot:
        si['reboot_reason'] = _reboot[dev_id]
    if 'laptop' in tags:
        # Server-derived edge-trigger state, mirrored so the demo does not
        # report a battery_health_low transition on its first heartbeat. All
        # the seeded health_pct values sit above the 50% default threshold.
        si['_batt_low'] = False
    # Operator textfile-collector metrics. Names must match
    # ^[a-z][a-z0-9_]{0,63}$ or the sanitizer drops them.
    if dev_id in ('ng01', 'nc01', 'gt01'):
        si['custom_metrics'] = {
            'queue_depth': rng.randint(0, 40),
            'sync_lag_seconds': round(rng.uniform(0.2, 12.5), 2),
        }
    # Agent-evaluated custom checks. Keyed by the _DEMO_CUSTOM_CHECKS ids so a
    # result can never name a check the config does not define. 8.0.2: the registry checks of the Windows host report here too.
    _ccr = {}
    for c in _demo_custom_checks():
        res = _DEMO_AGENT_CHECK_RESULTS.get(c['id']) or _DEMO_REGISTRY_RESULTS.get(c['id'])
        if not res:
            continue                      # server-evaluated: no agent result
        if c['target_kind'] == 'tag' and c['target'] not in tags:
            continue
        if c['target_kind'] == 'host' and c['target'] != dev_id:
            continue
        _ccr[c['id']] = {'status': res[0], 'output': res[1]}
    if _ccr:
        si['custom_check_results'] = _ccr

    if not _linux:
        return

    # ── Linux-only host signals ─────────────────────────────────────────────
    si['cron'] = {
        'crontabs': [
            {'user': 'root', 'lines': ['17 * * * * /usr/sbin/logrotate /etc/logrotate.conf',
                                       '@daily /usr/local/sbin/rp-housekeeping.sh']},
            {'user': 'deploy', 'lines': ['*/5 * * * * /opt/deploy/bin/sync.sh --quiet']},
        ],
        'cron_d': [
            {'file': '/etc/crontab',
             'lines': ['25 6 * * * root test -x /usr/sbin/anacron || '
                       'cd / && run-parts --report /etc/cron.daily']},
        ],
    }
    # Default-gateway reachability + the RTT the ping already measured. No
    # `history` key: the sanitizer only carries one forward from the PREVIOUS
    # heartbeat, so a seeded one would be dropped on the first beat.
    si['gateway'] = {'ip': '10.0.0.254', 'reachable': dev_id != 'ha01',
                     'latency_ms': round(rng.uniform(0.4, 4.2), 2)}
    # ECC counters come from EDAC, which only the server-class boards expose.
    if dev_id in ('pmx01', 'tnas', 'pr01'):
        si['ecc'] = {'ce': (18 if dev_id == 'tnas' else 0), 'ue': 0,
                     'controllers': 2}
    # SSH host-key fingerprints — the MITM/reimage tripwire's baseline.
    si['ssh_hostkeys'] = {
        kt: 'SHA256:' + base64.b64encode(
            hashlib.sha256(f'{dev_id}|{kt}'.encode()).digest()
        ).decode('ascii').rstrip('=')
        for kt in ('ssh-ed25519', 'ssh-rsa', 'ecdsa-sha2-nistp256')
    }
    # USB inventory, keyed VID:PID. Only the boxes somebody physically touches.
    if dev_id in ('pmx01', 'tnas', 'pi1'):
        si['usb'] = {'0424:2514': 'Standard Microsystems USB 2.0 Hub',
                     '0781:5583': 'SanDisk Ultra Fit',
                     '1d6b:0003': 'Linux Foundation xHCI Host Controller'}
    # Mail queue depth — only the hosts that run an MTA.
    if dev_id in ('ng01', 'nc01'):
        si['mailq'] = 0 if dev_id == 'ng01' else 41
    # A stale NFS share and an fstab entry that never mounted. The sanitizer
    # keeps path/issue/fstype and drops the agent's `device`, so don't seed it.
    if dev_id == 'nc01':
        si['mount_issues'] = [
            {'path': '/mnt/share', 'issue': 'stalled', 'fstype': 'cifs'},
            {'path': '/mnt/scratch', 'issue': 'missing', 'fstype': 'ext4'},
        ]
    # The OOM kill that took jellyfin down — the same event log_watch records
    # in jf01's kernel buffer, so the two surfaces agree.
    if dev_id == 'jf01':
        si['last_oom_ts'] = now() - 5395
        si['last_oom_proc'] = 'ffmpeg'
    # fail2ban posture. Most Linux hosts do not run it; the two internet-facing
    # ones do, and the sanitizer computes banned_count itself.
    if dev_id in ('ng01', 'fw01'):
        si['fail2ban'] = {'available': True, 'jails': [
            {'name': 'sshd', 'banned': ['198.51.100.9', '203.0.113.201'],
             'total_banned': 47, 'total_failed': 1382},
            {'name': 'nginx-botsearch', 'banned': [],
             'total_banned': 6, 'total_failed': 118},
        ]}
    else:
        si['fail2ban'] = {'available': False}


def _demo_top_processes(dev_id, rng):
    """The agent's CPU+memory leaders — [{pid, name, cpu, mem}].

    This is one of the two boxes CLAUDE.md's box-overflow rule names by hand
    (top processes, mount issues), and with no host reporting it the rendered
    overflow gate had nothing to measure. 20 rows so the cap is exercised
    rather than merely present.
    """
    pool = ['systemd', 'sshd', 'nginx', 'php-fpm', 'postgres', 'mariadbd',
            'python3', 'node', 'dockerd', 'containerd', 'qemu-system-x86_64',
            'zfs', 'smbd', 'jellyfin', 'ffmpeg', 'gitea', 'prometheus',
            'grafana', 'restic', 'rsync', 'journald', 'chronyd', 'unbound',
            'redis-server']
    picks = rng.sample(pool, 20)
    out = []
    for i, name in enumerate(picks):
        out.append({'pid': 400 + rng.randint(1, 30000),
                    'name': name,
                    'cpu': round(max(0.0, rng.gauss(28 - i * 1.3, 4)), 1),
                    'mem': round(max(0.0, rng.gauss(18 - i * 0.8, 3)), 2)})
    return out


# v2.6.0/v3.13.0: sample desired host configs for the Host Configuration modal
# + fleet export demo. Keyed by device id; SSH keys are placeholders.
_DEMO_HOST_CONFIG = {
    'ng01': {
        'services': ['nginx.service', 'fail2ban.service'],
        'hosts': '127.0.0.1 localhost\n10.0.0.10 ng01 nginx.lab\n10.0.0.2 adguard.lab',
        'motd': 'Authorized access only — nginx reverse proxy (managed by RemotePower).',
        'resolv_conf': 'nameserver 10.0.0.2\nsearch lab',
    },
    'nc01': {
        'services': ['apache2.service', 'php8.2-fpm.service', 'mariadb.service'],
        'hosts': '127.0.0.1 localhost\n10.0.0.13 nc01 nextcloud.lab',
        'motd': 'Nextcloud — data on /mnt/share (CIFS). Managed by RemotePower.',
        'cron': '30 2 * * * mysqldump --single-transaction nextcloud | zstd -o /mnt/share/db/nc.sql.zst',
    },
}


def _demo_sshgw_opted_in(dev):
    os_name = str(dev.get('os') or '').lower()
    if dev.get('agentless') or any(w in os_name for w in ('windows', 'mac', 'darwin')):
        return False
    return int(hashlib.sha256(dev['id'].encode()).hexdigest(), 16) % 4 != 0


def _demo_sshgw_key(user, name, added_days, used_hours):
    blob = b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20' + hashlib.sha256(
        ('demo-sshgw-' + user + name).encode()).digest()
    fp = 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
    return {'fingerprint': fp, 'type': 'ssh-ed25519',
            'key': 'ssh-ed25519 ' + base64.b64encode(blob).decode(),
            'name': name, 'comment': f'{user}@{name}',
            'added': now() - 86400 * added_days,
            'last_used': now() - 3600 * used_hours}


def build_sshgw_state() -> dict:
    out = {}
    for dev in FAKE_DEVICES:
        if _demo_sshgw_opted_in(dev):
            rng = _seeded_random(dev['id'], 'sshgw')
            out[dev['id']] = {'tunnel_seen': now() - rng.randint(10, 600),
                              'last_session': now() - rng.randint(600, 86400 * 3)}
    return out


def build_sshgw_sessions() -> dict:
    ids = [d['id'] for d in FAKE_DEVICES if _demo_sshgw_opted_in(d)]
    rng = _seeded_random('sshgw-sessions')
    rows = []
    for i in range(24):
        user = rng.choice(['alice', 'alice', 'bob'])
        did = rng.choice(ids)
        started = now() - rng.randint(300, 86400 * 6)
        dur = rng.randint(20, 5400)
        rows.append({
            'session_id': _stable_hex('sshgw', i, nbytes=8), 'username': user,
            'fingerprint': _demo_sshgw_key(user, 'laptop', 40, 1)['fingerprint'],
            'device_id': did, 'target': did + '.rp',
            'client_ip': rng.choice(['198.51.100.23', '203.0.113.41', '192.0.2.77']),
            'started': started, 'duration_s': dur,
            'bytes_in': rng.randint(4_000, 900_000),
            'bytes_out': rng.randint(20_000, 40_000_000),
            'reason': rng.choice(['client closed', 'client closed', 'host closed']),
        })
    rows.sort(key=lambda r: r['started'])
    return {'sessions': rows}


def build_ip_intel() -> dict:
    """The table of addresses: attackers with provider verdicts, a few reports and
    active blocks. Addresses are from the documentation ranges, so nothing real is
    named. What arrives between sweeps is the intake, `build_ip_intel_intake`."""
    return _ip_intel_documents()[0]


def build_ip_intel_intake() -> dict:
    """The intake: the queue, each Linux host's sensor record in every state the page
    can show, and the edge feeds' places in their logs."""
    return _ip_intel_documents()[1]


def _ip_intel_engine():
    """(threat_evidence, ip_intel) from the checkout the seeder sits in. What the demo says was reported is what the
    engine writes for the demo's evidence (the words, the category ids, whether it is enough to report), so the
    Threat Intel page of the demo cannot say something the product would not."""
    import importlib
    sys.path.insert(0, str(_CGI_DIR))
    try:
        return importlib.import_module('threat_evidence'), importlib.import_module('ip_intel')
    finally:
        sys.path.remove(str(_CGI_DIR))


def _ip_intel_filed(engine, ev, seen) -> list:
    """What was sent to each service for this evidence: the engine's own text and category ids."""
    te, ii = engine
    text = ii.evidence_comment(ev)
    return [{'at': seen, 'prov': prov, 'cats': list(te.categories(ev, prov)), 'comment': text, 'ok': True}
            for prov in ii.PROVIDERS]


def _ip_intel_why_not(engine, ev) -> str:
    """The reason the engine gives for not reporting this evidence yet. The evidence has to be short of every
    threshold: a row that says "not reported" while its evidence qualifies is a demo of something that cannot happen."""
    te, ii = engine
    ok, why = te.qualifies(ev, ii.DEFAULTS['report_min_count'], ii.DEFAULTS['edge_report_after'],
                           ii.DEFAULTS['report_waf_after'])
    if ok:
        raise SystemExit(f'seed: evidence for {ev.get("ip")} is enough to report ({why}), and the row says it was not')
    return why


def _ip_intel_documents() -> tuple:
    rng = _seeded_random('ip-intel')
    engine = _ip_intel_engine()
    linux = [d for d in FAKE_DEVICES if _demo_sshgw_opted_in(d)]
    isps = ['Example Hosting GmbH', 'Demo Cloud LLC', 'Sample Telecom', 'Placeholder VPS']
    attackers, blocks = {}, {}
    for i in range(18):
        ip = f'198.51.100.{100 + i}' if i % 3 else f'203.0.113.{40 + i}'
        score = rng.choice([100, 100, 97, 91, 64, 33, 12, 0])
        seen = now() - rng.randint(120, 86400 * 5)
        targets = rng.sample(linux, rng.randint(1, 2))
        devs = {d['id']: {'count': rng.randint(21, 400),
                          'unit': rng.choice(['sshd.service', 'sshd.service', 'nginx.access']),
                          'at': seen} for d in targets}
        att = {'first_seen': seen - rng.randint(0, 86400), 'last_seen': seen,
               'devices': devs, 'checked_at': seen,
               'verdict': {'score': score, 'reports': rng.randint(0, 5000) if score else 0,
                           'country': rng.choice(['DE', 'NL', 'US', 'CN', 'BR', 'RU', 'VN']),
                           'isp': rng.choice(isps), 'usage': 'Data Center/Web Hosting/Transit',
                           'providers': {'abuseipdb': {'score': score, 'reports': 10},
                                         'sniffcat': {'score': max(0, score - 10), 'reports': 2}}},
               'reported': ({'abuseipdb': seen, 'sniffcat': seen} if score >= 50 else {}),
               'errors': {}}
        if score >= 90:
            d0 = targets[0]['id']
            blocks.setdefault(d0, {})[ip] = {'at': seen, 'until': now() + rng.randint(3600, 86400),
                                             'score': score, 'by': 'auto', 'kind': 'ssh'}
        else:
            for x in devs.values():
                x['not_blocked'] = f'score {score} is below 90'
        # What the hosts' logs showed. Every attacker that went for a web server
        # carries the day's evidence, a few were banned by fail2ban or CrowdSec,
        # and the ones already reported keep what was said to each service, so the
        # page's Evidence column, its details row and the report text all have
        # something to render.
        web_attack = any(x['unit'] == 'nginx.access' for x in devs.values())
        if web_attack or i % 4 == 0:
            # what the address did, as attack classes; the words of a report come from the engine, below
            mix = rng.choice([['sqli', 'traversal'], ['config_probe', 'scanner'], ['login_brute'], ['rce'], ['ssh_brute']])
            n = rng.randint(12, 380)
            told = bool(att['reported'])
            # An address that was not reported yet is short of every threshold: under ten requests, and nothing a WAF
            # or a ban engine decided. The draws below are made either way, so the rest of the demo stays what it was.
            if not told:
                n = min(n, 9)
            # a class is named by the request kind the sensor sends for it (threat_evidence._REQ_KINDS)
            req_kind = {'login_brute': 'login', 'config_probe': 'config'}
            tok = {'web': {f'req:{req_kind.get(c, c)}': max(3, n - 7 * k) if told else max(1, n - 2 * k)
                           for k, c in enumerate(mix) if c != 'ssh_brute'}}
            src = {'web': n}
            ev = {'ip': ip, 'first': seen - 1800, 'last': seen, 'src': src, 'tok': tok,
                  'ans': rng.choice([0, 0, 2, 5]), 'blk': max(0, n - 3), 'ban': [], 'dec': 0,
                  'cve': ['CVE-2021-44228'] if 'rce' in mix else []}
            if 'ssh_brute' in mix:
                ev.update(src={'f2b': 4}, tok={'f2b': {'jail:sshd': 4}}, ban=['sshd'] if told else [], ans=0, blk=0)
            elif rng.random() < 0.5:
                refused = rng.randint(3, 40)
                if told:
                    ev['src']['waf'] = refused
                    ev['tok']['waf'] = {'crs:942100': refused, 'crstag:attack-sqli': refused}
            if rng.random() < 0.35 and told:
                # a second jail beside whatever the mix gave, never in its place: the evidence keeps saying what the mix was
                ev['ban'] = ev['ban'] + ['nginx-blocked']
                ev['src']['f2b'] = ev['src'].get('f2b', 0) + 2
                ev['tok'].setdefault('f2b', {})['jail:nginx-blocked'] = 2
            # What each class asked for, as the sensor's samples (8.0.1). A fixed table and no draw from `rng`, so the rest of the
            # demo stays what it was; the traversal path is long enough to be cut, so the page is seen with a path at its limit.
            asked = {'sqli': ('GET', '/index.php', 403), 'config_probe': ('GET', '/.env', 404), 'scanner': ('GET', '/wp-login.php', 404),
                     'login_brute': ('POST', '/wp-login.php', 401), 'rce': ('GET', '/cgi-bin/luci/', 403),
                     'traversal': ('GET', ('/' + '..%2f' * 20)[:80] + '...', 403)}
            ev['smp'] = [{'f': 'web', 'm': m, 'p': path, 'c': code, 't': seen - 60 * (k + 1)}
                         for k, (m, path, code) in enumerate(asked[c] for c in mix if c in asked)]
            if told:
                att['ev_reported'] = {'at': seen, 'ev': ev}
                att['report_log'] = _ip_intel_filed(engine, ev, seen)
            else:
                att['ev'] = ev
                why = _ip_intel_why_not(engine, ev)
                att['errors'] = {'abuseipdb': f'not reported: {why}', 'sniffcat': f'not reported: {why}'}
        attackers[ip] = att
    # The edge feeds (v7.3.0): what Cloudflare refused and what the honeypot Worker
    # caught are queued under two ids that are not hosts. A few addresses were
    # banned by the honeypot and reported at once, one used a credential the
    # honeypot had handed out, and one is Cloudflare's own refusals, still counting.
    # Each row: the feed, the evidence, the count, whether it was reported, and what the feed kept of the requests
    # (8.0.1: method and path, no status). The words and the category ids of a report are the engine's.
    edge_rows = (
        ('edge:trap', {'src': {'trap': 3}, 'tok': {'trap': {'trap:bait': 2, 'trap:robots': 1}}, 'trp': 1}, 3, True,
         (('GET', '/.env'), ('GET', '/.git/config'), ('GET', '/old-backups/'))),
        ('edge:trap', {'src': {'trap': 1}, 'tok': {'trap': {'trap:canary': 1}}, 'trp': 1}, 1, True, (('POST', '/wp-login.php'),)),
        ('edge:trap', {'src': {'trap': 2}, 'tok': {'trap': {'trap:login': 2}}, 'trp': 1}, 2, True,
         (('GET', '/phpmyadmin/'), ('GET', '/administrator/'))),
        ('edge:trap', {'src': {'trap': 1}, 'tok': {'trap': {'trap:impostor': 1}}, 'trp': 0}, 1, False, ()),
        ('edge:cloudflare', {'src': {'cf': 14}, 'tok': {'cf': {'req:wordpress': 9, 'cf:custom': 5}}, 'blk': 14}, 14, True,
         (('GET', '/wp-login.php'), ('POST', '/xmlrpc.php'), ('GET', '/wp-content/debug.log'))),
        # Bot Fight Mode refusals are a weak signal: they count as attempts and not as refusals, so two are not enough
        ('edge:cloudflare', {'src': {}, 'tok': {'cf': {'cf:bot': 2}}, 'blk': 2}, 2, False, (('GET', '/index.php'),)),
    )
    for k, (dev, base, n, reported, asked) in enumerate(edge_rows):
        ip = f'192.0.2.{20 + k}'
        seen = now() - rng.randint(300, 86400)
        ev = dict({'ip': ip, 'first': seen - 600, 'last': seen, 'ans': 0, 'blk': 0, 'ban': [],
                   'dec': 0, 'trp': 0, 'cve': []}, **base)
        ev['smp'] = [{'f': 'trap' if dev == 'edge:trap' else 'cf', 'm': m, 'p': path, 'c': 0, 't': seen - 60 * j}
                     for j, (m, path) in enumerate(asked)]
        att = {'first_seen': seen - 600, 'last_seen': seen, 'checked_at': seen,
               'devices': {dev: {'count': n, 'unit': 'edge-feed', 'at': seen,
                                 'not_blocked': 'seen at the edge only, so there is no host to block it on'}},
               'verdict': {'score': 88 if reported else 21, 'reports': 40 if reported else 1,
                           'country': rng.choice(['NL', 'RU', 'US']), 'isp': rng.choice(isps),
                           'usage': 'Data Center/Web Hosting/Transit',
                           'providers': {'abuseipdb': {'score': 88 if reported else 21, 'reports': 12},
                                         'sniffcat': {'score': 70 if reported else 10, 'reports': 3}}},
               'reported': {'abuseipdb': seen, 'sniffcat': seen} if reported else {}, 'errors': {}}
        if reported:
            att['in_list'] = now() - 1500          # the demo's last sync listed what was reported
            att['ev_reported'] = {'at': seen, 'ev': ev}
            att['report_log'] = _ip_intel_filed(engine, ev, seen)
        else:
            att['ev'] = ev
            why = _ip_intel_why_not(engine, ev)
            att['errors'] = {'abuseipdb': f'not reported: {why}', 'sniffcat': f'not reported: {why}'}
        attackers[ip] = att
    # The firewall's own syslog (v7.4.0): a scan it refused, two hits on its decoy port,
    # Suricata and CrowdSec alerts. They sit on the OPNsense row, with a score under the
    # blocking line, so each reads the way any other host's evidence does. The comments
    # are the text threat_evidence builds (test_v740_appliance_sensor compares them).
    arng = _seeded_random('ip-intel', 'appliance')
    appliance_rows = (
        ({'src': {'fw': 38}, 'tok': {'fw': {'fw:scan': 38}}}, 'port scanning', 38, 'firewall log', [14], [4], True),
        ({'src': {'dp': 2}, 'tok': {'dp': {'dp:hit': 2}}, 'trp': 1}, 'connecting to a decoy port', 2, 'decoy port',
         [14], [4], True),
        ({'src': {'ids': 14}, 'tok': {'ids': {'ids:scanner': 9, 'ids:rce': 5}}, 'cve': ['CVE-2021-44228']},
         'remote code execution attempts and vulnerability scanning (CVE-2021-44228)', 14, 'intrusion detection',
         [15, 21, 19], [13, 21, 5], True),
        ({'src': {'cs': 6}, 'tok': {'cs': {'cs:crowdsecurity/ssh-bf': 6}}, 'dec': 1}, 'SSH brute force', 6, 'CrowdSec',
         [18, 22], [17, 18], True),
        ({'src': {'ids': 3}, 'tok': {'ids': {'ids:probe': 3}}}, 'probing for exposed files and admin pages', 3,
         'intrusion detection', [], [], False),
    )
    for k, (base, phrase, n, seen_by, abuse, sniff, reported) in enumerate(appliance_rows):
        ip = f'192.0.2.{40 + k}'
        seen = now() - arng.randint(300, 86400)
        score = arng.choice([55, 62, 71, 78, 84]) if reported else arng.choice([8, 17, 29])
        ev = dict({'ip': ip, 'first': seen - 600, 'last': seen, 'ans': 0, 'blk': 0, 'ban': [],
                   'dec': 0, 'trp': 0, 'cve': []}, **base)
        att = {'first_seen': seen - 600, 'last_seen': seen, 'checked_at': seen,
               'devices': {'fw01': {'count': n, 'unit': 'threat-sensor', 'at': seen,
                                    'not_blocked': f'score {score} is below 90'}},
               'verdict': {'score': score, 'reports': arng.randint(2, 900),
                           'country': arng.choice(['NL', 'RU', 'US', 'CN']), 'isp': arng.choice(isps),
                           'usage': 'Data Center/Web Hosting/Transit',
                           'providers': {'abuseipdb': {'score': score, 'reports': 12},
                                         'sniffcat': {'score': max(0, score - 10), 'reports': 3}}},
               'reported': {'abuseipdb': seen, 'sniffcat': seen} if reported else {}, 'errors': {}}
        if reported:
            att['ev_reported'] = {'at': seen, 'ev': ev}
            text = f"{phrase}: {n} attempts within 10 minutes, seen by {seen_by} (reported by RemotePower)"
            att['report_log'] = [
                {'at': seen, 'prov': 'abuseipdb', 'cats': abuse, 'comment': text, 'ok': True},
                {'at': seen, 'prov': 'sniffcat', 'cats': sniff, 'comment': text, 'ok': True}]
        else:
            att['ev'] = ev
            att['errors'] = {'abuseipdb': f'not reported: {n} of 10 attempts so far',
                             'sniffcat': f'not reported: {n} of 10 attempts so far'}
        attackers[ip] = att
    edge = {
        'polled': now() - 240, 'at': now() - 240,
        'cf': {'state': 'ok', 'at': now() - 240, 'rows': 38, 'kept': 16, 'mode': 'events',
               'ignored': {'not_an_attack_source': 112, 'not_a_refusal': 57, 'list_rule': 9},
               'zones': [{'name': 'demo.example'}, {'name': 'shop.demo.example'}],
               'rules_unreadable': False, 'truncated': False},
        'trap': {'state': 'ok', 'at': now() - 240, 'hits': 17, 'kept': 12,
                 'ignored': {'not_evidence': 4, 'own_or_shared_address': 1},
                 'workers': ['trap-sink'], 'truncated': False},
    }
    # Each Linux host's sensor, in every state the page can show: reading well, a
    # quiet log, one the agent may not read, a layout it could not understand, a
    # configured file that is not there, and a host whose web server logs the proxy.
    def _src(kind, path, state='ok', lines=0, parsed=None, events=0, fmt='', proxied=None):
        r = {'kind': kind, 'path': path, 'state': state, 'lines': lines,
             'parsed': lines if parsed is None else parsed, 'events': events}
        if fmt:
            r['fmt'] = fmt
        if proxied is not None:
            r['proxied'] = proxied
        if events and path != 'syslog':      # 8.0.4: what the server added up over the last day
            r['day'] = [[now() // 3600, events]]
        return r
    sensors = {}
    for k, d in enumerate(linux):
        web = [_src('web', '/var/log/nginx/access.log', lines=2400 + 37 * k, events=60 + k, fmt='custom',
                    proxied=(k % 3 == 0)),
               _src('err', '/var/log/nginx/error.log', lines=310, events=4, fmt='nginx'),
               _src('f2b', '/var/log/fail2ban.log', lines=88, events=9),
               _src('waf', '/var/log/modsec_audit.log', lines=41, events=12, fmt='native')]
        if k % 5 == 1:
            web.append(_src('web', '/var/log/nginx/blocked.log', state='idle', fmt='combined'))
        if k % 5 == 2:
            web.append(_src('waf', '/var/log/modsec_audit.log.1', state='denied'))
        if k % 5 == 3:
            web.append(_src('web', '/var/log/nginx/request-length.log', state='unparsed',
                            lines=900, parsed=0, fmt='generic'))
        if k % 5 == 4:
            web.append(_src('web', '/var/log/nginx/old-site.access.log', state='missing'))
        if k % 6 == 0:
            web.append(_src('cs', 'cscli', lines=7, events=3))
        sensors[d['id']] = {
            'at': now() - rng.randint(20, 600), 'sources': web, 'events': 6 + k, 'dropped': 0,
            'throttled': 0, 'ignored': ({'cloudflare': 412} if k % 3 == 0 else {}),
            'hour': {'h': now() // 3600, 'n': 6 + k}}
    # The firewall is read from its syslog, not by an agent (v7.4.0): one row per kind of
    # line the receiver understood. It has no web server, so its record is these rows only.
    sensors['fw01'] = {
        'at': now() - 40, 'events': 5, 'dropped': 0, 'throttled': 0, 'ignored': {},
        'hour': {'h': now() // 3600, 'n': 5},
        'sources': [_src('fw', 'syslog', lines=6120, events=2), _src('ids', 'syslog', lines=214, events=2),
                    _src('cs', 'syslog', lines=9, events=1)]}
    # A ban by hand (v7.3.0): the operator banned the first host-seen address with a score
    # of 90 or more at the edge, and on the host that saw it. The list holds it, and the
    # host has its block, so the row shows both the marker and an Unban button.
    edgeban = {}
    for ip, att in attackers.items():
        if not ip.startswith('192.0.2.') and (att.get('verdict') or {}).get('score', 0) >= 90:
            edgeban[ip] = {'at': now() - 3600, 'until': now() + 23 * 3600, 'by': 'alice'}
            att['in_list'] = now() - 1500
            for dev_id in att.get('devices') or {}:
                if not str(dev_id).startswith('edge:'):
                    blocks.setdefault(dev_id, {})[ip] = {'at': now() - 3600, 'until': now() + 23 * 3600,
                                                         'by': 'alice', 'kind': 'manual'}
            break
    # The edge blocklist (v7.3.0): one sync that went through, so the page shows the
    # list's counts, where each part came from, and what the last run changed. Keys
    # are the ones edge_blocklist_handlers._record keeps.
    listed = [f'198.51.100.{100 + i}' for i in range(0, 18, 3)] + [f'203.0.113.{40 + i}' for i in range(1, 18, 3)]
    edgelist = {
        'attempt': now() - 1500,
        'last': {
            'mode': 'apply', 'at': now() - 1500, 'state': 'ok', 'changed': True, 'created': False,
            'list': {'name': 'remotepower_blocklist', 'id': _stable_hex('edgelist', 'demo', nbytes=16),
                     'exists': True, 'items': 168, 'managed': True,
                     'description': 'Managed by RemotePower. Sources: own, abuseipdb, sniffcat.'},
            'capacity': 10000, 'size': 171, 'current': 168, 'added': len(listed), 'removed': 3, 'trimmed': 0,
            'dropped': {'protected': 2},
            'kept': {'always': 0, 'own': 9, 'abuseipdb': 118, 'sniffcat': 44},
            'offered': {'always': 0, 'own': 9, 'abuseipdb': 118, 'sniffcat': 44},
            'sources': {'abuseipdb': {'from': 'copy', 'at': now() - 9000, 'n': 120, 'error': ''},
                        'sniffcat': {'from': 'download', 'at': now() - 1500, 'n': 44, 'error': ''}},
            'failed': {}, 'added_sample': listed,
            'removed_sample': ['198.51.100.200', '203.0.113.99', '198.51.100.201'],
        },
        'src': {'abuseipdb': {'at': now() - 9000, 'n': 120, 'ips': ''},
                'sniffcat': {'at': now() - 1500, 'n': 44, 'ips': ''}},
        'calls': {'day': time.strftime('%Y-%m-%d', time.gmtime(now())), 'abuseipdb': 1, 'sniffcat': 1},
    }
    # 8.0.0: the Tor relay that gt01 calls in the Traffic demo, with a verdict and an attack on ng01 three hours ago, so the Detections rule that looks again at the addresses a host
    # called has something to find, and the Traffic tab shows a country and a network for it. Fixed values and no draw from rng, so nothing seeded after this changes.
    attackers['185.220.101.45'] = {
        'first_seen': now() - 86400 * 2, 'last_seen': now() - 3 * 3600, 'checked_at': now() - 3 * 3600,
        'devices': {'ng01': {'count': 64, 'unit': 'nginx.access', 'at': now() - 3 * 3600, 'not_blocked': 'score 88 is below 90'}},
        'verdict': {'score': 88, 'reports': 412, 'country': 'DE', 'isp': 'Example Hosting GmbH', 'usage': 'Data Center/Web Hosting/Transit',
                    'providers': {'abuseipdb': {'score': 88, 'reports': 12}, 'sniffcat': {'score': 78, 'reports': 3}}},
        'reported': {}, 'errors': {},
    }
    # 8.0.1: what RemotePower asked the two services, newest last as the store keeps it. Fixed values, drawn from nothing, so nothing seeded after this changes. One
    # SniffCat report went unanswered and one was refused as a repeat, so the card shows more than the green rows.
    ips = sorted(attackers)[:6]
    reqlog = []
    for n, (prov, op, ip, status, result, note) in enumerate([
            ('abuseipdb', 'check', ips[0], 200, 'ok', ''), ('sniffcat', 'check', ips[0], 200, 'ok', ''),
            ('abuseipdb', 'report', ips[0], 200, 'ok', ''),
            ('sniffcat', 'report', ips[0], 500, 'server error', 'Internal server error. Please report this to: support@sniffcat.com'),
            ('abuseipdb', 'check', ips[1], 200, 'ok', ''), ('sniffcat', 'check', ips[1], 200, 'ok', ''),
            ('abuseipdb', 'report', ips[1], 429, 'already reported', 'You can only report the same IP address once in 15 minutes.'),
            ('sniffcat', 'report', ips[1], 0, 'no answer', 'unreachable: TimeoutError'),
            ('abuseipdb', 'blacklist', '', 200, 'ok', ''), ('sniffcat', 'blacklist', '', 200, 'ok', ''),
            ('abuseipdb', 'check', ips[2], 200, 'ok', ''), ('sniffcat', 'check', ips[2], 200, 'ok', ''),
            ('abuseipdb', 'report', ips[2], 200, 'ok', ''), ('sniffcat', 'report', ips[2], 429, 'rate limited', 'Submission rate limit exceeded')]):
        reqlog.append({'at': now() - (14 - n) * 97, 'prov': prov, 'op': op, 'ip': ip, 'status': status,
                       'ms': 120 + (n * 37) % 410, 'result': result, 'note': note})
    _demo_ai_hunt_intel(attackers, blocks)       # 8.0.4: after the request log, which names the first addresses of the table
    table = {'attackers': attackers, 'blocks': blocks,
             'edge': edge, 'edgelist': edgelist, 'edgeban': edgeban,
             'reqlog': reqlog,
             'budget': {'day': time.strftime('%Y-%m-%d', time.gmtime(now())),
                        'abuseipdb': 18, 'sniffcat': 18},
             'last_sweep': now()}
    # 8.0.1: what the hosts sent, newest last as the intake keeps it: passes that carried addresses, one the hour's limit held back and one that
    # carried only things the server set aside, so the Request log shows the lines a host's sensor makes as well as the requests made.
    host_ids = [d['id'] for d in linux][:3]
    seen_ips = sorted(attackers)
    log = []
    for n, (host, k, queued, throttled, aside) in enumerate([(0, 3, 3, 0, {}), (1, 2, 2, 0, {}), (0, 4, 4, 0, {'cloudflare': 1}),
                                                              (2, 1, 0, 1, {}), (1, 0, 0, 0, {'cloudflare': 2})]):
        log.append({'at': now() - (6 - n) * 211, 'device_id': host_ids[host % len(host_ids)], 'n': k, 'queued': queued,
                    'throttled': throttled, 'ignored': aside, 'dropped': 0, 'ips': seen_ips[n:n + k][:5]})
    intake = {'adopted': True, 'queue': [], 'sensors': sensors, 'log': log,
              'cursors': {'cf': now() - 330, 'trap': now() - 330}}
    return table, intake


def _demo_serial(dev_id, device):
    """The serial number build_hardware gives one demo disk, read from the record it builds, so the
    pieces that name a drive by its serial (a drive's own temperature lines, the alert on a hot one)
    cannot drift from the hardware record."""
    for d in build_hardware().get(dev_id, {}).get('smart', []):
        if d.get('device') == device:
            return d['serial']
    raise RuntimeError(f'the demo has no disk {device} on {dev_id}')


# 7.4.9: where a demo host's CPU time goes, in percent: (I/O wait, steal). The others get a small figure of their own, worked out from
# the host id so it is the same on every run.
_DEMO_CPU_TIME = {
    'tnas': (31.0, 0.0),      # the NAS waits for its disks
    'bk01': (18.5, 0.0),      # the backup host, during its run
    'jf01': (2.2, 12.5),      # a guest on a busy hypervisor
}


def _demo_cpu_time(dev: dict, busy: float) -> dict:
    """The CPU-time shares the Linux agent sends (cpu_user ... cpu_steal) for a demo host whose CPU is `busy` percent used. Derived
    from the CPU figure and the host id, with no draw from the random stream, so no other figure of the demo moves."""
    h = int(hashlib.md5(str(dev['id']).encode(), usedforsecurity=False).hexdigest()[:4], 16)
    io, steal = _DEMO_CPU_TIME.get(dev['id'], (round(0.1 + (h % 15) / 10, 1), round((h // 15 % 8) / 10, 1)))
    io = round(min(io, max(0.0, 100.0 - busy)), 1)
    irq = round(min(busy * 0.04, 3.0), 1)
    nice = round(min(busy * 0.03, 2.0), 1)
    system = round(busy * 0.22, 1)
    user = round(max(0.0, busy - system - nice - irq - steal), 1)
    idle = round(max(0.0, 100.0 - busy - io), 1)
    return {'cpu_user': user, 'cpu_nice': nice, 'cpu_system': system, 'cpu_idle': idle, 'cpu_iowait': io, 'cpu_irq': irq, 'cpu_steal': steal}


def _demo_cpu_time_other(busy: float, windows: bool) -> dict:
    """The CPU-time shares the Windows or macOS agent sends: psutil's, for the states the system has. Windows has user, system, idle and
    interrupts (interrupt time and deferred procedure calls together), macOS user, nice, system and idle; neither has an I/O wait or a
    steal state, so those keys are not there. Derived from the CPU figure alone, with no draw from the random stream."""
    system = round(busy * 0.25, 1)
    extra = round(min(busy * 0.05, 3.0), 1) if windows else round(min(busy * 0.03, 2.0), 1)
    user = round(max(0.0, busy - system - extra), 1)
    idle = round(max(0.0, 100.0 - user - system - extra), 1)
    return {'cpu_user': user, 'cpu_system': system, 'cpu_idle': idle, ('cpu_irq' if windows else 'cpu_nice'): extra}


# the two Linux agents of the demo that do not hold the push channel open (the opt-in daemon is not on their path), so the bolt is on most hosts and not on all
_DEMO_NO_PUSH = {'bk01', 'pr01'}
# 8.0.2: the one interface of each of the other agented Linux hosts, named as that kind of host names it (the three with more than one are set in build_devices, and the Windows laptop
# and the Mac in _demo_record_fidelity). The Pi has its cable, the two Alpine boxes are the wifi-attached ones of the platform health above, the virtual machines are virtio (`ens18`)
# and the two small x86 boxes name their port by the slot it is in. The address and the MAC are the host's own.
_DEMO_NIC = {'pi1': 'eth0', 'ng01': 'ens18', 'jf01': 'enp1s0', 'gt01': 'ens18', 'ha01': 'wlan0', 'nc01': 'ens18', 'vw01': 'wlan0', 'pr01': 'ens18', 'bk01': 'enp2s0'}


def build_devices() -> dict:
    """Build devices.json with sysinfo, last_seen, and per-mount disks."""
    out = {}
    seen_offset_max = 90  # most devices last seen 0–90s ago, all "online"
    for dev in FAKE_DEVICES:
        rng = _seeded_random(dev['id'], 'sysinfo')
        last_seen = now() - rng.randint(5, seen_offset_max)
        rec = {
            'name':        dev['name'],
            'token':       'demo-token-' + dev['id'],   # never used (demo blocks heartbeats)
            'os':          dev['os'],
            'ip':          dev['ip'],
            'mac':         dev['mac'],
            'group':       dev['group'],
            'tags':        dev['tags'],
            'enrolled_at': now() - 86400 * rng.randint(30, 365),
            'last_seen':   last_seen,
            'agentless':   dev['agentless'],
            'connected_to': dev.get('connected_to', ''),
            # v3.0.2: most devices are monitored; bk01 (backup.lab) is
            # intentionally unmonitored to showcase how alerts get
            # suppressed for a device that's mid-migration / decommissioning.
            # This is also what makes the dashboard tile counts diverge
            # from the raw device list.
            'monitored':   dev.get('monitored', dev['id'] != 'bk01'),
            # SSH gateway opt-in: every Linux agent host except a couple, so the
            # page shows both states.
            'sshgw_enabled': _demo_sshgw_opted_in(dev),
            # 300s, not 60s: the offline threshold is
            # max(online_ttl, poll_interval * offline_missed_polls) + grace, and
            # at 60s the seeded fleet went dark five minutes after every seed.
            # See the offline_missed_polls note in build_config().
            'poll_interval': 300,
            # Most of the fleet runs the current agent; a minority lag one/two
            # minors so the "upgrade available" affordance has something to show.
            'version':     (None if dev['agentless']
                            else rng.choice([CURRENT_VERSION, CURRENT_VERSION,
                                             CURRENT_VERSION,
                                             _older(CURRENT_VERSION, 0),
                                             _older(CURRENT_VERSION, 1)])),
            'hostname':    dev['name'],
            # v3.5.0: site assignment (most devices belong to one of three sites)
            'site':        SITE_OF.get(dev['id'], ''),
        }
        # v3.8.0: last-boot reason for a couple of hosts so the device drawer
        # shows why they rebooted recently.
        boot_reasons = {
            'pmx01': ('kernel upgrade', now() - 3600 * 3),
            'ng01':  ('self-update',    now() - 86400 * 2),
        }
        if dev['id'] in boot_reasons:
            rec['last_boot_reason'], rec['last_boot_reason_at'] = boot_reasons[dev['id']]
        if not dev['agentless'] and _demo_script_results(dev['id']):
            rec['custom_script_results'] = _demo_script_results(dev['id'])
        # v7.4.9 (Discussion #30): a host that runs apt upgrades in the Extended mode. Absent means Standard, as the
        # API stores it; only an apt host can have one, and the demo's apt hosts are the Debian-family ones.
        if dev['id'] in _DEMO_EXTENDED_UPGRADE:
            rec['upgrade_mode'] = 'extended'
        if not dev['agentless']:
            # Agented hosts get a believable sysinfo block — different
            # devices stress different resources to exercise the alert
            # thresholds in the UI. Per-device randomness is seeded so
            # the same device always reports the same numbers.
            cpu_count = rng.choice([2, 2, 4, 4, 4, 8, 8, 16])
            mem_total_gb = rng.choice([4, 8, 8, 16, 16, 32, 64])
            stress = rng.random()    # 0..1, used to vary which device looks "stressed"
            if stress > 0.85:
                # ~15% of devices are in some kind of warning state
                mem_pct = rng.uniform(86, 96)
                load_per_cpu = rng.uniform(1.6, 2.8)
            elif stress > 0.65:
                mem_pct = rng.uniform(60, 84)
                load_per_cpu = rng.uniform(0.4, 1.2)
            else:
                mem_pct = rng.uniform(20, 55)
                load_per_cpu = rng.uniform(0.05, 0.5)

            mounts = [{'path': '/', 'percent': round(rng.uniform(15, 78), 1),
                       'used_gb': 0, 'total_gb': rng.choice([20, 40, 60, 100])}]
            # Add /var on some devices, and a giant /backup on the storage hosts
            if 'storage' in dev['tags'] or 'nas' in dev['tags']:
                mounts.append({'path': '/mnt/data', 'percent': round(rng.uniform(60, 92), 1),
                               'used_gb': 0, 'total_gb': rng.choice([2000, 4000, 8000])})
            elif 'backup' in dev['tags']:
                mounts.append({'path': '/mnt/backup', 'percent': round(rng.uniform(70, 95), 1),
                               'used_gb': 0, 'total_gb': rng.choice([4000, 8000])})
            else:
                mounts.append({'path': '/var', 'percent': round(rng.uniform(35, 72), 1),
                               'used_gb': 0, 'total_gb': rng.choice([10, 20, 40])})
            # v3.13.0: a CIFS/NFS network share on media/web/app hosts, so the
            # demo shows the "net" badge (drawer + Monitor), the per-mount Trends
            # series and the disk-fill Forecast for a network mount.
            if 'media' in dev['tags'] or 'web' in dev['tags'] or 'cloud' in dev['tags']:
                _share = rng.choice(['//192.168.2.100/data', '//truenas.lab/media',
                                     '10.0.0.20:/export/backups'])
                mounts.append({'path': '/mnt/share',
                               'percent': round(rng.uniform(48, 88), 1),
                               'used_gb': 0, 'total_gb': rng.choice([2000, 8000, 18000]),
                               'fstype': 'cifs' if _share.startswith('//') else 'nfs4',
                               'network': True, 'server': _share})
            # Compute used_gb from percent × total_gb so the numbers are self-consistent
            for m in mounts:
                m['used_gb'] = round(m['total_gb'] * m['percent'] / 100, 1)
                if 'windows' not in str(dev.get('os') or '').lower() and 'mac' not in str(dev.get('os') or '').lower():
                    m.setdefault('fstype', 'ext4')       # what the Linux agent reports for a local volume (the Windows laptop's volumes are drawn the Linux way, a gap that is not this one's)

            _disk_total = round(sum(m['total_gb'] for m in mounts
                                    if not m.get('network')), 1)
            rec['sysinfo'] = {
                'cpu_count':    cpu_count,
                # v3.13.0: CMDB Hardware panel reads cpu/mem_total_mb/disk_total_gb/kernel
                'cpu':          rng.choice([
                                    'Intel(R) Xeon(R) E-2336 @ 2.90GHz',
                                    'AMD Ryzen 7 5800X 8-Core', '13th Gen Intel Core i5-13500',
                                    'AMD EPYC 7302P 16-Core', 'Intel(R) Core(TM) i7-10700']),
                # mem_total_gb is not a field any agent sends — mem_total_mb
                # is the one. It was dropped, so nothing read it either way.
                'mem_total_mb': mem_total_gb * 1024,
                'disk_total_gb': _disk_total,
                'mem_percent':  round(mem_pct, 1),
                'swap_percent': round(rng.uniform(0, 8), 1),
                'loadavg_1m':   round(load_per_cpu * cpu_count, 2),
                # Only loadavg_1m exists; 5m/15m were invented and dropped.

                'mounts':       mounts,
                # v7.0.0: cpu_percent and disk_percent were NEVER SEEDED, so the
                # CPU and Disk columns of the device table were blank on every
                # host of the demo, along with the same two fields in the Data
                # Explorer, the AI fleet preamble and the resource checks —
                # `cpu_percent` alone is read in 21 places. Both are DERIVED from
                # figures this function already computed rather than rolled
                # separately, so the demo is internally consistent: a host the
                # load average calls busy also reads busy in the CPU column, and
                # the disk figure agrees with the mounts panel beside it.
                # Saturating rather than linear: load-per-CPU above ~1 does not
                # keep raising utilisation (it is queueing, often on I/O), and a
                # linear multiplier pinned three hosts at exactly 99.0, which
                # reads as the clamp artefact it was. 1 - e^-load lands busy
                # hosts at 80-95%, medium at 30-60%, idle at 5-20%.
                'cpu_percent':  round(min(99.0, max(0.4,
                                     100 * (1 - _math.exp(-load_per_cpu))
                                     + rng.gauss(0, 3))), 1),
                'disk_percent': max([m['percent'] for m in mounts
                                     if not m.get('network')] or [0.0]),
                'kernel':       rng.choice(['6.1.0-21-amd64', '6.8.0-31-generic', '6.6.32-current']),
                # v7.0.0: was `uptime_s`, which NOTHING on the server reads —
                # the numeric field every consumer wants is `uptime_seconds`
                # (added v6.1.2 precisely so hosts could be ranked by uptime).
                # The seeder had been writing a dead key.
                'uptime_seconds': rng.randint(86400, 86400 * 180),
                # v7.0.0: the host's own hostname. Seeded from the device's real
                # hostname so topology and LLDP joins, which match on it, line up
                # on the demo the way they do in the field.
                'hostname':     dev.get('hostname') or dev.get('name') or dev['id'],
                # v7.0.0: UEFI Secure Boot, and the clock. One host 
                # skewed so the clock_skew check and the AI "clock unsynced" flag
                # have something to show — an all-green demo teaches nothing.
                'secure_boot':  bool(rng.random() < 0.7),
                'clock':        ({'synced': False, 'offset_ms': 4200.0}
                                 if dev['id'] == 'jf01'
                                 else {'synced': True,
                                       'offset_ms': round(rng.uniform(-40, 40), 1)}),
                # v7.0.0: file-descriptor and conntrack headroom — both have
                # configurable warn/crit thresholds and both rendered blank.
                'fd_percent':   round(rng.uniform(2, 28), 1),
                'conntrack_percent': round(rng.uniform(1, 22), 1),
                # v7.0.2: the summary the Patches drawer + the fleet patch
                # catalog read. `upgradable` alone left handle_patch_catalog
                # with nothing to aggregate — it groups BY PACKAGE off
                # upgradable_names, so the whole page rendered empty and every
                # host landed in "devices without detail". third_party is the
                # same story for the flatpak/snap/pip rollup. Both names come
                # from _demo_package_inventory so this count can never disagree
                # with packages.json's list for the same host.
                'packages':     _demo_sysinfo_packages(dev['id']),
                # The server stamps this on every packages report; seeded so the
                # Packages drawer card's "Last scan" pill has a time before the
                # demo ever sees a heartbeat (it never does — heartbeats are
                # blocked here).
                'pkg_scan_ts':  now() - rng.randint(600, 6 * 3600),
                # v6.2.2: kernel modules visible from the agent context (healthy)
                # so the demo shows the forced module-visibility Check passing.
                'modules_visible': True,
                # v6.1.2: auto-update posture — a realistic mix of self-patching
                # and manually-patched hosts drives the "Auto-update posture" view.
                'autoupdate':   {'enabled': rng.choice([True, True, False]),
                                 'mechanism': rng.choice(['unattended-upgrades',
                                                          'dnf-automatic', ''])},
            }
            # 7.4.9: where this host's CPU time goes, worked out from its CPU figure. The Linux agent sends all seven shares; the Windows
            # and macOS agents send the states their system has (no I/O wait, no steal); an appliance sends none.
            _os = (dev.get('os') or '').lower()
            if 'windows' in _os:
                rec['sysinfo'].update(_demo_cpu_time_other(rec['sysinfo']['cpu_percent'], windows=True))
            elif 'macos' in _os or 'mac os' in _os:
                rec['sysinfo'].update(_demo_cpu_time_other(rec['sysinfo']['cpu_percent'], windows=False))
            elif not any(x in _os for x in ('junos', 'unifi')):
                rec['sysinfo'].update(_demo_cpu_time(dev, rec['sysinfo']['cpu_percent']))
            # 8.0.0: what a Linux agent says about itself on every heartbeat: the monitor types its own probe engine runs (so a monitor of
            # any of the seven can be handed to it) and that it can put a compose project back on the images it had before an update
            # (so the automatic image update's rollback option does not hold the host back). The Windows and macOS agents say neither:
            # they run tcp, http and ping, and cannot roll back.
            if not any(x in _os for x in ('windows', 'macos', 'mac os', 'junos', 'unifi')):
                rec['sysinfo']['probe_types'] = list(_AGENT_PROBE_TYPES)
                rec['sysinfo']['compose_rollback'] = True
                # 8.0.0: a Linux agent that holds the push channel open says so in every heartbeat, and the server keeps the time it last said it
                # (push_seen), which the host list, the cards and the drawer show as a small bolt. The demo's agents all hold it but two, so the page shows both.
                if dev['id'] not in _DEMO_NO_PUSH:
                    rec['push_seen'] = last_seen
                rec['sysinfo']['discovered'] = [{'id': a, 'via': list(v), 'port': p, 'scope': sc, 'container': c} for a, p, sc, v, c in _DEMO_APPS.get(dev['id'], ())]
            # v3.11–v3.13: device-drawer cards — access watch (recent logins),
            # systemd timers, listening ports w/ scope (Exposure), per-host
            # storage/RAID health, and the firewall posture + fingerprint.
            _demo_enrich_sysinfo(dev, rng, rec['sysinfo'])
            if dev['id'] in _DEMO_INTERNAL_HOSTS:
                rec['exposure_internal'] = True
            # v3.8.0: failed systemd units (drives the failed_units attention
            # item + AI-investigate playbook) and logged-in users (drawer
            # System Info). A couple of hosts have failures to demo the signal.
            _FAILED_UNITS = {
                'jf01': ['jellyfin.service', 'plex-update.timer'],
                'nc01': ['backup-nightly.service'],
            }
            if dev['id'] in _FAILED_UNITS:
                rec['sysinfo']['failed_units'] = _FAILED_UNITS[dev['id']]
            rec['sysinfo']['logged_in'] = rng.choice([
                [], ['root'], ['ops'], ['root', 'ops'], ['deploy'],
            ])
            # Add a few common services
            rec['services'] = build_device_services(dev, rng)

            # v2.6.0/v3.13.0: a desired host config on a couple of hosts so the
            # Host Configuration modal and the fleet "Export all host configs"
            # action have content. Audit-only (apply disabled) — demo is read-only.
            if dev['id'] in _DEMO_HOST_CONFIG:
                rec['host_config'] = {
                    'desired': _DEMO_HOST_CONFIG[dev['id']],
                    'desired_at': last_seen - 86400 * 3,
                    'apply_enabled': False, 'enforce': False,
                    'drift': {},
                }

            # v2.2.0+: compose_projects for demo realism. Only devices that
            # have docker in their tags (media, web, proxy, git, cloud,
            # metrics, monitoring) get any; the rest report none. Project
            # names + paths mirror the kind of layout a homelab actually
            # has on disk.
            compose = _build_demo_compose_projects(dev, rng)
            if compose:
                rec['compose_projects'] = compose
                rec['compose_projects_ts'] = last_seen
        else:
            # Agentless network gear is SNMP-polled. device_list only attaches
            # an snmp_status snapshot when the device record itself has
            # snmp.enabled (api.py ~7058); the per-device cache lives in
            # snmp_data.json (build_snmp_data). Without this the SNMP pill and
            # the SNMP-Metrics page stay blank even with the cache populated.
            rec['snmp'] = {'enabled': True, 'community': 'public',
                           'port': 161, 'version': '2c'}

        # v6.1.0 coverage fill: per-interface MAC list (device drawer network
        # panel — distinct from cmdb.json's NAT-focused `interfaces`, see
        # build_cmdb()). Only the multi-NIC hosts, so it looks intentional
        # rather than padded onto every device.
        if dev['id'] == 'pmx01':
            rec.setdefault('sysinfo', {})['network'] = [
                {'iface': 'eno1', 'ip': '10.0.1.10', 'mac': dev['mac']},
                {'iface': 'eno2', 'ip': '10.0.1.11', 'mac': '52:54:00:11:01:11'},
            ]
        elif dev['id'] == 'tnas':
            rec.setdefault('sysinfo', {})['network'] = [
                {'iface': 'mgmt0', 'ip': '10.0.1.20', 'mac': dev['mac']},
                {'iface': 'stor0', 'ip': '10.0.1.21', 'mac': '52:54:00:11:01:21'},
            ]
        elif dev['id'] == 'fw01':
            rec.setdefault('sysinfo', {})['network'] = [
                {'iface': 'em0', 'ip': '203.0.113.7',  'mac': dev['mac']},
                {'iface': 'em1', 'ip': '10.0.0.254',   'mac': '52:54:00:11:00:ff'},
                {'iface': 'em2', 'ip': '10.0.99.1',    'mac': '52:54:00:11:00:fd'},
            ]
        elif dev['id'] in _DEMO_NIC and not dev.get('agentless'):
            rec.setdefault('sysinfo', {})['network'] = [{'iface': _DEMO_NIC[dev['id']], 'ip': dev['ip'], 'mac': dev['mac']}]

        # The counters of a host with more than one interface are those of its first one (the agent names each by its interface; the sample had one called eth0 for every host).
        _io = (rec.get('sysinfo') or {}).get('network_io')
        _nics = (rec.get('sysinfo') or {}).get('network')
        if isinstance(_io, list) and _io and isinstance(_nics, list) and _nics:
            _io[0]['iface'] = _nics[0]['iface']

        # v7.0.2: per-device log rules. /api/logs/rules is built purely from
        # each DEVICE record's `log_watch` list, so with none seeded the Logs
        # page's per-device rule table was empty however many global rules
        # log_rules_global.json carried. Shape is what handle_device_update
        # stores: {unit, pattern} and nothing else.
        _DEMO_LOG_RULES = {
            'ng01': [{'unit': 'nginx.service',
                      'pattern': r'upstream timed out|connect\(\) failed'},
                     {'unit': 'sshd.service',
                      'pattern': 'Failed password|Invalid user'}],
            'nc01': [{'unit': 'backup-nightly.service',
                      'pattern': 'Fatal|FAILURE'}],
        }
        if dev['id'] in _DEMO_LOG_RULES:
            rec['log_watch'] = _DEMO_LOG_RULES[dev['id']]

        if dev['id'] in _DEMO_DEPENDS_ON:
            rec['depends_on'] = _DEMO_DEPENDS_ON[dev['id']]

        # v6.1.0 coverage fill: guided CIS remediation is a per-host opt-in
        # (default off) — a couple of package-manager hosts have it on so the
        # Compliance page shows the fix-it action, most stay off to show the
        # gate itself.
        if dev['id'] in ('ng01', 'gt01'):
            rec['remediation_enabled'] = True

        # v6.1.0 coverage fill: OPNsense connector — DISABLED. Even in
        # read-only demo mode, GET requests reach the live connector code
        # (_enforce_read_only only blocks mutations), so enabled:true here
        # would make ordinary page loads fire a real outbound HTTPS call to
        # a fake host. enabled:false short-circuits before any network I/O
        # while still showing the connector as "configured" in the UI.
        if dev['id'] == 'fw01':
            rec['opnsense'] = {'enabled': False, 'api_key': 'demo-key-not-real',
                                'api_secret': 'demo-secret-not-real',
                                'port': 443, 'verify': False}

        # v7.4.4 (#54): one drive on the NAS has temperature lines of its own, so the Hardware tab shows a
        # filled box beside the grey ones. /dev/sdd sits in a warm bay and is held to 50 and 55, a little
        # above the 45 and 50 the fleet sets for hard disks.
        if dev['id'] == 'tnas':
            rec['metric_thresholds'] = {'drivetemp_per_serial': {
                _demo_serial('tnas', '/dev/sdd'): {'warn': 50, 'crit': 55}}}
        # 8.0.2: the release the server keeps with a Linux host, and the volumes as each agent names them (no draw: nothing else of the host moves)
        _demo_record_fidelity(dev, rec)
        # 8.0.2, second half: what the agents of the 8.0.2 release report beyond the first half (no draw: nothing else of the host moves)
        _demo_second_half_signals(dev, rec)
        # 8.0.3: the update and command keys each agent pins (agent_release_pins, names only). No draw, so nothing else of the host
        # moves: two hosts require the post-quantum key, some pin both keys, some GPG alone and the rest nothing, so the readiness
        # view on the Release Signing page has every kind of row.
        _pins_ix = sum(map(ord, dev['id'])) % 5
        rec['agent_release_pins'] = ('gpg,mldsa,require-pq' if dev['id'] in ('ng01', 'gt01')
                                     else 'gpg,mldsa' if _pins_ix == 0
                                     else 'gpg,require-signed-updates' if _pins_ix in (1, 2) else '')
        out[dev['id']] = rec
    return out


_DEMO_COMPOSE_BY_TAG = {
    'media':       [('jellyfin',   '/opt/stacks/jellyfin'),
                    ('sonarr',     '/opt/stacks/arr'),
                    ('radarr',     '/opt/stacks/arr/radarr')],
    'web':         [('caddy',      '/srv/caddy'),
                    ('wizarr',     '/home/ops/wizarr')],
    'proxy':       [('caddy',      '/srv/caddy'),
                    ('authelia',   '/srv/authelia')],
    'git':         [('gitea',      '/opt/gitea')],
    'cloud':       [('nextcloud',  '/opt/nextcloud'),
                    ('collabora',  '/opt/collabora')],
    'metrics':     [('prometheus', '/opt/monitoring/prometheus'),
                    ('grafana',    '/opt/monitoring/grafana')],
    'home':        [('homeassistant', '/opt/homeassistant'),
                    ('zigbee2mqtt',   '/opt/zigbee2mqtt')],
}


def _build_demo_compose_projects(dev, rng):
    """Return a list of {path, dir, name, mtime} compose entries for the
    device based on its tags. Empty list = device has docker but no
    compose projects (or doesn't have docker at all)."""
    out = []
    seen_dirs = set()
    for tag in dev.get('tags', []):
        for name, base_dir in _DEMO_COMPOSE_BY_TAG.get(tag, []):
            if base_dir in seen_dirs:
                continue
            seen_dirs.add(base_dir)
            out.append({
                'path':  base_dir + '/docker-compose.yml',
                'dir':   base_dir,
                'name':  name,
                'mtime': now() - rng.randint(86400, 86400 * 60),
            })
    return out[:8]


def build_device_services(dev, rng) -> dict:
    """Per-device watched services. Tag-driven so a 'web' device gets nginx."""
    svcs = {'sshd.service': 'active'}    # everyone has ssh
    if 'firewall' in dev['tags']:
        svcs.update({'nftables.service': 'active', 'unbound.service': 'active'})
    if 'dns' in dev['tags']:
        svcs.update({'pihole-FTL.service': 'active', 'lighttpd.service': 'active'})
    if 'web' in dev['tags'] or 'proxy' in dev['tags']:
        svcs.update({'nginx.service': 'active'})
    if 'media' in dev['tags']:
        # one device has a failing service, so the dashboard
        # has something interesting to show
        svcs.update({'jellyfin.service': rng.choice(['active', 'active', 'failed'])})
    if 'git' in dev['tags']:
        svcs.update({'gitea.service': 'active'})
    if 'home' in dev['tags']:
        svcs.update({'home-assistant.service': 'active'})
    if 'cloud' in dev['tags']:
        svcs.update({'apache2.service': 'active', 'php8.2-fpm.service': 'active'})
    if 'metrics' in dev['tags']:
        svcs.update({'prometheus.service': 'active', 'grafana-server.service': 'active'})
    if 'backup' in dev['tags']:
        svcs.update({'restic-backup.timer': 'active'})
    if 'hypervisor' in dev['tags']:
        svcs.update({'pve-cluster.service': 'active', 'pveproxy.service': 'active'})
    if 'nas' in dev['tags']:
        svcs.update({'smbd.service': 'active', 'nfs-server.service': 'active'})
    return svcs


def build_metrics() -> dict:
    """Per-device 60-point metric history (1 hour at 1-minute resolution).

    Smooth curves with a slow drift so the sparkline charts look natural.
    """
    out = {}
    for dev in FAKE_DEVICES:
        if dev['agentless']:
            continue
        rng = _seeded_random(dev['id'], 'metrics')
        baseline_cpu = rng.uniform(8, 35)
        baseline_mem = rng.uniform(25, 70)
        baseline_disk = rng.uniform(30, 75)
        points = []
        for i in range(60):
            ts = now() - (59 - i) * 60
            points.append({
                'ts': ts,
                'cpu':  max(0, min(100, baseline_cpu + rng.gauss(0, 4))),
                'mem':  max(0, min(100, baseline_mem + rng.gauss(0, 1.5))),
                'disk': max(0, min(100, baseline_disk + rng.gauss(0, 0.3))),
            })
        out[dev['id']] = points
    return out


def _audit_facts(**kw) -> dict:
    """How a demo container was started, in the form containers.normalize_container keeps it (container_audit.clean_facts)."""
    f = {'v': 1, 'privileged': False, 'readonly_rootfs': False, 'has_healthcheck': False, 'cap_add': [], 'cap_drop': [],
         'security_opt': [], 'devices': [], 'user': '', 'mounts': [], 'ports': [], 'net_mode': '', 'pid_mode': '',
         'ipc_mode': '', 'userns_mode': ''}
    f.update(kw)
    return f


# 7.4.9: the run options of the demo containers, by name. A container that is not listed was started plainly. mosquitto has
# none, as if its agent were older, so the audit says "not audited" for it.
_DEMO_AUDIT = {
    'vaultwarden': _audit_facts(readonly_rootfs=True, has_healthcheck=True, user='1000:1000', security_opt=['no-new-privileges']),
    'jellyfin': _audit_facts(devices=['/dev/dri/renderD128'], user='1000', has_healthcheck=True),
    'homeassistant': _audit_facts(privileged=True, net_mode='host', has_healthcheck=True),
    'zwave-js': _audit_facts(devices=['/dev/ttyUSB0'], user='1000'),
    'pihole': _audit_facts(cap_add=['NET_ADMIN'], has_healthcheck=True,
                           ports=[{'port': 53, 'proto': 'tcp', 'ip': ''}, {'port': 53, 'proto': 'udp', 'ip': ''},
                                  {'port': 80, 'proto': 'tcp', 'ip': ''}]),
    'node-exporter': _audit_facts(net_mode='host', pid_mode='host', user='65534', readonly_rootfs=True,
                                  mounts=[{'src': '/', 'dst': '/host', 'rw': False}]),
    'gitea': _audit_facts(has_healthcheck=True, mounts=[{'src': '/var/run/docker.sock', 'dst': '/var/run/docker.sock', 'rw': True}],
                          ports=[{'port': 3000, 'proto': 'tcp', 'ip': ''}]),
    'gitea-db': _audit_facts(user='999', has_healthcheck=True, ports=[{'port': 5432, 'proto': 'tcp', 'ip': ''}]),
    'nextcloud-cache': _audit_facts(user='999', has_healthcheck=True, security_opt=['no-new-privileges']),
    'mosquitto': None,
}


def build_containers() -> dict:
    """A handful of docker containers per services-flavoured device."""
    out = {}
    for dev in FAKE_DEVICES:
        if dev['agentless']:
            continue
        containers = []
        rng = _seeded_random(dev['id'], 'containers')

        catalogue = {
            'nginx.lab':         [('nginx', 'nginx:1.27', 'running', 0)],
            'jellyfin.lab':      [('jellyfin', 'jellyfin/jellyfin:latest', 'running', 0)],
            'gitea.lab':         [('gitea', 'gitea/gitea:1.22', 'running', 0),
                                  ('gitea-db', 'postgres:16', 'running', 0)],
            'nextcloud.lab':     [('nextcloud', 'nextcloud:30-apache', 'running', 0),
                                  ('nextcloud-db', 'mariadb:11', 'running', 0),
                                  ('nextcloud-cache', 'redis:7', 'running', 1)],
            'vaultwarden.lab':   [('vaultwarden', 'vaultwarden/server:latest', 'running', 0)],
            'home-assistant.lab':[('homeassistant', 'homeassistant/home-assistant:stable', 'running', 0),
                                  ('mosquitto', 'eclipse-mosquitto:2', 'running', 0),
                                  ('zwave-js', 'zwavejs/zwave-js-ui:latest', 'running', 0)],
            'pihole.lab':        [('pihole', 'pihole/pihole:latest', 'running', 0)],
            'prometheus.lab':    [('prometheus', 'prom/prometheus:latest', 'running', 0),
                                  ('grafana', 'grafana/grafana:latest', 'running', 0),
                                  ('node-exporter', 'prom/node-exporter:latest', 'running', 0)],
        }
        items = catalogue.get(dev['name'], [])
        for (cname, image, status, restarts) in items:
            # v6.4.2: this MUST match what containers.normalize_container
            # produces, because that is what every reader consumes. It used to
            # emit `restarts`/`started` inside a `{'containers': …,
            # 'last_updated': …}` envelope — neither of which any reader looks
            # at, so the demo's Containers page, drawer table and footprint
            # panel were all empty. (Never trust a fixture as shape evidence.)
            repo, _, tag = image.partition(':')
            containers.append({
                'name':          cname,
                'image':         repo,
                'tag':           tag or 'latest',
                'status':        ('Up %d hours' % rng.randint(2, 400)
                                  if status == 'running' else 'Exited (0) 2 hours ago'),
                'restart_count': restarts,
                'started_at':    now() - rng.randint(86400, 86400 * 30),
                'ports':         [],
                'runtime':       'docker',
                'health':        rng.choice(['healthy', 'healthy', '']),
                'health_output': '',
                'health_streak': 0,
                'cpu_percent':   round(rng.uniform(0.0, 12.0), 1),
                'mem_percent':   round(rng.uniform(1.0, 40.0), 1),
                'mem_usage':     '%dMiB' % rng.randint(24, 900),
                # Half the demo fleet is uncapped, which is the point the
                # "unlimited" flag on the card is trying to make.
                'mem_limit_bytes': rng.choice([0, 256 * 1024 ** 2, 1024 ** 3]),
                'cpu_limit_cores': 0,
                # 7.4.9: how the container was started, for the hardening audit (None: the agent could not tell)
                'audit':         (dict(_DEMO_AUDIT[cname], **{}) if _DEMO_AUDIT.get(cname) is not None else None)
                                 if cname in _DEMO_AUDIT else _audit_facts(),
            })
            # 7.4.9: one container on Home Assistant fails its own health check, so the demo shows the
            # badge, the Needs attention count and the alert with the check's output.
            if dev['id'] == 'ha01' and cname == 'zwave-js':
                containers[-1].update({
                    'status': 'Up 3 hours (unhealthy)', 'health': 'unhealthy', 'health_streak': 4,
                    'health_output': 'wget: can\'t connect to remote host (127.0.0.1): Connection refused'})

        if containers:
            out[dev['id']] = {
                'ts':    now() - rng.randint(30, 200),
                'items': containers,
            }
    return out


def _demo_monitors():
    """The synthetic-monitor list, shared by build_config and
    build_monitor_history so a monitor's history can never be keyed on a label
    the config does not define."""
    return [
            # slo_ids attach a monitor to a config.slo_objects entry.
            # _compute_slo_objects aggregates purely off these, so an object
            # with no monitor naming it renders a row with zero checks.
            {'label': 'Public site — nginx.lab', 'type': 'http',
             'target': 'https://nginx.lab/', 'target_kind': 'host',
             'expect_status': 200, 'max_latency_ms': 800,
             'slo_ids': ['slo-public-web']},
            {'label': 'Nextcloud status endpoint', 'type': 'http',
             'target': 'https://nextcloud.lab/status.php', 'target_kind': 'host',
             'body_match': {'mode': 'contains', 'value': 'installed'},
             'slo_ids': ['slo-public-web']},
            {'label': 'Gitea Postgres', 'type': 'db',
             'target': 'gitea.lab:5432', 'target_kind': 'host', 'db_kind': 'postgres',
             'slo_ids': ['slo-internal']},
            {'label': 'Vaultwarden cache', 'type': 'db',
             'target': 'vaultwarden.lab:6379', 'target_kind': 'host', 'db_kind': 'redis'},
            {'label': 'Pi-hole resolves itself', 'type': 'dns',
             'target': 'pihole.lab', 'target_kind': 'host', 'expect': '10.0.2.10',
             'slo_ids': ['slo-internal']},
            {'label': 'Core switch reachability', 'type': 'icmp',
             'target': 'switch-core', 'target_kind': 'host',
             'max_latency_ms': 20, 'max_loss_pct': 5},
            {'label': 'Critical hosts — tag ping sweep', 'type': 'ping',
             'target': 'critical', 'target_kind': 'tag'},
            {'label': 'Route to Frankfurt DC', 'type': 'path',
             'target': 'truenas.lab', 'target_kind': 'host'},
            {'label': 'Nextcloud login flow', 'type': 'http_flow', 'steps': [
                {'url': 'https://nextcloud.lab/login', 'method': 'GET', 'expect_status': 200},
                {'url': 'https://nextcloud.lab/status.php', 'method': 'GET',
                 'expect_contains': 'installed'},
            ]},
            {'label': 'Edge site — probed from the HQ relay', 'type': 'ping',
             'target': 'nginx.lab', 'target_kind': 'host',
             'via_satellite': _stable_hex('satellite', 'hq-relay', nbytes=8)},
            # 7.4.9: probed by the agent of a host, from where it is: a service on the host's own loopback.
            {'label': 'Gitea web — from gt01', 'type': 'http',
             'target': 'http://127.0.0.1:3000/', 'target_kind': 'host',
             'expect_status': 200, 'via_host': 'gt01'},
            {'label': 'Gitea Postgres — from gt01', 'type': 'tcp',
             'target': '127.0.0.1:5432', 'target_kind': 'host', 'via_host': 'gt01'},
            # 8.0.0: the four handshake monitors. A server's own greeting, not only a connect; no mail is sent and no password is used.
            {'label': 'Mail relay accepts mail (SMTP)', 'type': 'smtp',
             'target': 'mail.lab:587', 'target_kind': 'host', 'tls': 'starttls'},
            {'label': 'Mailbox answers (IMAP)', 'type': 'imap',
             'target': 'mail.lab:993', 'target_kind': 'host', 'tls': 'tls'},
            {'label': 'Gitea SSH answers', 'type': 'ssh',
             'target': 'gitea.lab:22', 'target_kind': 'host'},
            {'label': 'Clock of the NTP server', 'type': 'ntp',
             'target': 'ntp.lab', 'target_kind': 'host', 'max_offset_ms': 500},
    ]


def build_host_monitor_results() -> dict:
    """The last result of each monitor a host's agent or a satellite probes -> satellite_monitors.json (7.4.9). The two share the
    store, keyed by the monitor's label, and a result names who probed it (`by`), as the server writes it. Fixed numbers, so no other
    part of the seed moves. A monitor with no result here would show as waiting for its first one."""
    t = now()
    detail = {'http': ('200', 14.6), 'tcp': ('open', 0.8), 'ping': ('reachable', 3.2)}
    out = {}
    for m in _demo_monitors():
        if m.get('via_host'):
            by = f"host:{m['via_host']}"
        elif m.get('via_satellite'):
            by = f"satellite:{m['via_satellite']}"
        else:
            continue
        text, ms = detail.get(m['type'], ('ok', 1.0))
        out[m['label']] = {'label': m['label'], 'type': m['type'], 'target': m['target'], 'ok': True, 'detail': text,
                           'checked': t - 41, 'latency_ms': ms, 'by': by}
    return out


def build_monitor_history() -> dict:
    """Check history per monitor → monitor_history.json.

    The store is ``{monitor LABEL: [{ts, ok, detail, ms}]}`` — run_monitors_if_due
    writes ``mh[r['label']]`` — and _prune_orphan_monitor_history deletes any key
    that is not a live monitor label.

    v7.0.2: this wrote ``{'targets': [...], 'history': {...}}`` with six invented
    probe ids. No consumer could reach a single one of the 300 samples: the
    latency percentiles, the uptime column, the SLO computation and the
    "monitors down" badge all index by label. The two wrapper keys were
    themselves orphan history rows (and, on the DB backends, two junk entity
    rows). Keying off _demo_monitors() means a renamed monitor takes its history
    with it.
    """
    out = {}
    for m in _demo_monitors():
        label = m['label']
        rng = _seeded_random(label, 'monitor')
        # Most checks succeeded; one monitor is flakier so the uptime column,
        # the error budget and the SLO burn-down all have a row worth reading.
        flaky = label == 'Nextcloud login flow'
        hist = []
        for i in range(50):
            ts = now() - (49 - i) * 300
            ok = rng.random() > (0.18 if flaky else 0.04)
            row = {'ts': ts, 'ok': ok,
                   'detail': 'ok' if ok else rng.choice(
                       ['timeout', 'unreachable', 'connection refused'])}
            # ms feeds the latency percentiles; only a successful check has one.
            if ok:
                row['ms'] = rng.randint(8, 420)
            hist.append(row)
        out[label] = hist
    return out


def build_cve_findings() -> dict:
    """A small but realistic batch of CVE findings.

    Mix of severities + affected packages; references real CVE IDs but
    these are paired with fake versions so any cross-check would fail
    safely (the demo isn't claiming these are real findings on real hosts).
    """
    # (vuln_id, severity, package, installed, fixed, summary, published)
    # Severity is lowercase — cve_scanner.summarize_findings buckets by the
    # literal string into {critical,high,medium,low}.
    #
    # 8.0.1: a Debian or Ubuntu scan files a finding under the SOURCE package and names the installed
    # packages built from it, and it stores one by one only what an update clears, what is critical or
    # high, and what is known to be exploited (cve_fixes.kept); the rest is counted per package in
    # `rollup`. So the two findings no update clears are high here (they were medium and low, which a
    # scan would not have stored), the medium and the low one have a fix, and each host carries a
    # count. tests/test_v801_deb_source_matching.py holds the seed to the rule.
    fake_cves = [
        ('CVE-2024-12345', 'high',     'openssh', '1:8.9p1-3ubuntu0.1', '1:8.9p1-3ubuntu0.10', 'Memory disclosure in pre-auth path.',        '2024-05-14'),
        ('CVE-2024-23456', 'critical', 'curl',    '7.81.0-1ubuntu1.16', '7.81.0-1ubuntu1.20',  'Heap overflow in URL parsing.',              '2024-03-27'),
        ('CVE-2024-34567', 'high',     'sudo',    '1.9.9-1ubuntu2.4',   '1.9.9-1ubuntu2.5',    'Privilege escalation via env var.',          '2024-06-02'),
        ('CVE-2024-45678', 'high',     'curl',    '7.81.0-1ubuntu1.16', '7.81.0-1ubuntu1.20',  'Information leak in cookie handling.',       '2024-04-18'),
        ('CVE-2023-99999', 'high',     'nginx',   '1.18.0-6ubuntu14.4', '1.18.0-6ubuntu14.5',  'Off-by-one in HTTP/2 frame parsing.',        '2023-11-09'),
        ('CVE-2024-56789', 'medium',   'bash',    '5.1-6ubuntu1',       '5.1-6ubuntu1.1',      'Out-of-bounds write in parameter expansion.', '2024-07-11'),
        ('CVE-2024-67890', 'low',      'tar',     '1.34+dfsg-1build3',  '1.34+dfsg-1ubuntu0.1.22.04.2', 'Endless loop on a crafted archive.', '2024-01-30'),
        ('CVE-2025-22222', 'high',     'openssl', '3.0.2-0ubuntu1.16',  '3.0.2-0ubuntu1.21+esm1', 'Timing side channel in ECDSA signing.',     '2025-02-11'),
    ]
    # v7.4.6 (#57): the fix status a scan writes for each finding. Four have a fix for the host's own
    # release, one is fixed only in a newer release, one has no fix yet, one (8.0.1) is fixed in Ubuntu
    # Pro only, and one is on a distribution the scanner cannot tell apart, which keeps the folded fixed
    # version. A finding that is not "fixed" or "unknown" names no version to install;
    # tests/test_v746_cve_fix_page.py holds the seeder to that.
    fix_status = {
        'CVE-2024-12345': ('fixed', None),
        'CVE-2024-23456': ('fixed', None),
        'CVE-2024-34567': ('newer_release', {'Debian:13': '1.9.16-1'}),
        'CVE-2024-45678': ('none', None),
        'CVE-2023-99999': ('unknown', None),
        'CVE-2024-56789': ('fixed', None),
        'CVE-2024-67890': ('fixed', None),
        'CVE-2025-22222': ('pro', {'Ubuntu:Pro:22.04:LTS': '3.0.2-0ubuntu1.21+esm1'}),
    }
    # the installed packages a finding filed under a source package names
    binaries = {
        'openssh': ['openssh-client', 'openssh-server', 'openssh-sftp-server'],
        'curl': ['curl', 'libcurl4'],
        'openssl': ['libssl3', 'openssl'],
        'nginx': ['nginx-core'],
    }
    rng = random.Random(42)
    # Canonical on-disk shape is {dev_id: {findings: [...], scanned_at: ts}} —
    # the same shape a real scan writes, so /api/cve/findings + the device drawer
    # both read it (and the KEV/EPSS overlay in kev_epss.json matches by vuln_id).
    out = {}
    only_counted = []
    # 8.0.2: no scan is made of the applications of a Windows host or a Mac, so the two have no result at all and the CVE page says they are not checked. They are the last two
    # hosts of the list, so the draws of the others are the ones they were.
    targets = [d['id'] for d in FAKE_DEVICES if not d['agentless'] and not _demo_inventory_manager(d['id'])]
    for dev_id in targets:
        n = rng.choices([0, 0, 1, 2, 3, 5], k=1)[0]
        if n == 0:
            # a patched host still has known vulnerabilities no update clears: it has a count and no list
            if rng.random() < 0.5:
                only_counted.append(dev_id)
            continue
        chosen = rng.sample(fake_cves, min(n, len(fake_cves)))
        if not out:
            chosen = list(fake_cves)      # one host shows every fix status, whatever the draw gives the others
        out[dev_id] = {
            'scanned_at': now() - 3600 * 6,
            'ecosystem': 'Ubuntu',
            'ruled': True,
            'rollup': _demo_cve_rollup(dev_id),
            'findings': [
                {'vuln_id': c[0], 'severity': c[1], 'package': c[2],
                 'version': c[3],
                 'fixed_version': c[4] if fix_status[c[0]][0] in ('fixed', 'unknown') else '',
                 'fix_status': fix_status[c[0]][0],
                 **({'fixed_elsewhere': fix_status[c[0]][1]} if fix_status[c[0]][1] else {}),
                 **({'binaries': binaries[c[2]]} if c[2] in binaries else {}),
                 'summary': c[5],
                 'published': c[6], 'aliases': [],
                 # `refs` is the key a scan writes and the page reads. This said `references`, so the
                 # demo never showed a link to an advisory.
                 'refs': [f'https://nvd.nist.gov/vuln/detail/{c[0]}']}
                for c in chosen
            ],
        }
    for dev_id in only_counted:       # after the hosts with findings: readers take the first as a sample
        out[dev_id] = {'scanned_at': now() - 3600 * 6, 'ecosystem': 'Ubuntu', 'ruled': True,
                       'rollup': _demo_cve_rollup(dev_id), 'findings': []}
    _demo_cve_account(out)            # 8.0.2: what each scan checked, and the kernel of a host that lists one
    return out


def _demo_cve_rollup(dev_id) -> dict:
    """What a scan counts per package for one demo host, in the shape cve_fixes.rollup writes: the total
    is the sum by severity, the sum by fix status, and the sum of the packages plus the rest."""
    rng = _seeded_random(dev_id, 'cve-rollup')
    named = [('linux', _DEMO_KERNEL_VERSIONS[_DEMO_KERNEL_LISTED[dev_id][0]] if dev_id in _DEMO_KERNEL_LISTED else '5.15.0-119.129', rng.randint(380, 720)),
             ('binutils', '2.38-4ubuntu2.6', rng.randint(40, 90)),
             ('vim', '2:8.2.3995-1ubuntu2.19', rng.randint(20, 60)),
             ('glibc', '2.35-0ubuntu3.8', rng.randint(4, 12)),
             ('openssh', '1:8.9p1-3ubuntu0.10', rng.randint(2, 9)),
             ('python3.10', '3.10.12-1~22.04.7', rng.randint(1, 6))]
    rest_packages, rest_count = rng.randint(3, 14), rng.randint(6, 40)
    total = sum(c for _, _, c in named) + rest_count
    low = total // 4
    unknown = total // 20
    pro = total // 15
    newer = total // 6
    # 8.0.2: of the kernel's findings that did not fit under the ceiling of a package (50 are stored one by one), the ones the newer kernel of the hypervisor already fixes are counted
    # as such; the host's page says how many (cve_fixes.rollup counts a finding by its fix status, and `reboot` is one)
    reboot = named[0][2] * 2 // 5 if dev_id in _DEMO_KERNEL_REPORTED else 0
    fix = {'newer_release': newer, 'none': total - newer - pro - reboot, 'pro': pro}
    if reboot:
        fix['reboot'] = reboot
    return {
        'total': total,
        'severity': {'medium': total - low - unknown, 'low': low, 'unknown': unknown},
        'fix': fix,
        'packages': [{'name': n, 'version': v, 'count': c} for n, v, c in named],
        'more': {'packages': rest_packages, 'count': rest_count},
    }


def build_kev_epss() -> dict:
    """v3.14.0 demo: the CISA KEV + FIRST EPSS overlay so the CVEs page ranks by
    real-world risk offline (no live feed fetch in the demo). Two of the seeded
    CVEs are flagged actively-exploited; all carry an EPSS probability. Matched
    to findings by vuln_id in _enrich_cve_findings()."""
    return {
        'kev': ['CVE-2024-23456', 'CVE-2023-99999'],
        'epss': {
            'CVE-2024-23456': 0.9421,
            'CVE-2023-99999': 0.6088,
            'CVE-2024-12345': 0.1773,
            'CVE-2024-34567': 0.0421,
            'CVE-2024-45678': 0.0093,
        },
        'last_checked': now() - 3600 * 5,
        'kev_error': '', 'epss_error': '',
    }


# The installed-package inventory the demo hosts report. Names/versions are
# real Debian-ish strings so the CVE scanner's ecosystem detection and the
# software-policy version comparison have something plausible to chew on.
_DEMO_INSTALLED_PACKAGES = [
    ('libssl3', '3.0.2-0ubuntu1.16'),
    ('curl', '7.81.0-1ubuntu1.16'),
    ('python3.10', '3.10.12-1~22.04.7'),
    ('linux-image-generic', '5.15.0.119.119'),
    ('systemd', '249.11-0ubuntu3.12'),
    ('openssh-server', '8.9p1-3ubuntu0.10'),
    ('nginx-core', '1.18.0-6ubuntu14.4'),
    ('docker.io', '24.0.5-0ubuntu1~22.04.1'),
    ('bash', '5.1-6ubuntu1.1'),
    ('coreutils', '8.32-4.1ubuntu1.2'),
    ('libc6', '2.35-0ubuntu3.8'),
    ('sudo', '1.9.9-1ubuntu2.4'),
    ('git', '2.34.1-1ubuntu1.11'),
    ('rsync', '3.2.7-0ubuntu0.22.04.2'),
    ('postgresql-14', '14.13-0ubuntu0.22.04.1'),
    ('redis-server', '5:6.0.16-1ubuntu1'),
    ('vim', '2:8.2.3995-1ubuntu2.19'),
    ('ca-certificates', '20240203~22.04.1'),
    ('telnet', '0.17-44build1'),          # a banned-software policy hit
    ('tcpdump', '4.99.1-3ubuntu0.2'),
]

# 8.0.1: the source package of an installed package where the name differs, as the agent reports it
_DEMO_SOURCE_OF = {
    'libssl3': 'openssl', 'libc6': 'glibc', 'openssh-server': 'openssh', 'nginx-core': 'nginx',
    'linux-image-generic': 'linux-meta', 'redis-server': 'redis',
}

# v7.4.9 (Discussion #30): hosts whose apt keeps a package back, because upgrading it needs a package that is not
# installed yet (a new kernel image). `apt-get upgrade` leaves it, `upgrade --with-new-pkgs` installs it. The names are
# part of the host's pending list too, as apt counts them, and tests/test_v749_seeder.py holds that. nc01 runs the
# Extended mode, jf01 the Standard one, so the Patch Report shows both with the same kind of package waiting.
_DEMO_KEPT_BACK = {
    'jf01': ['linux-image-generic'],
    'nc01': ['linux-image-generic'],
}
_DEMO_EXTENDED_UPGRADE = ('nc01',)

# Third-party managers the agent reports alongside the distro list. These feed
# the patch catalog's third-party rollup, which is manager-agnostic downstream
# but gated at ingest on this exact set of names.
_DEMO_THIRD_PARTY = {
    'flatpak': ['org.mozilla.firefox', 'com.spotify.Client'],
    'snap':    ['core22', 'lxd'],
    'pip':     ['requests', 'urllib3'],
}


def _demo_package_inventory(dev_id):
    """(installed, upgradable_names) for one device — one derivation, so the
    fleet-wide packages.json and the per-device sysinfo.packages summary can
    never disagree about how many updates a host has pending."""
    rng = _seeded_random(dev_id, 'packages')
    total = rng.randint(160, 420)
    installed = [{'name': n, 'version': v, 'arch': 'amd64',
                  **({'source': _DEMO_SOURCE_OF[n]} if n in _DEMO_SOURCE_OF else {})}
                 for n, v in _DEMO_INSTALLED_PACKAGES]
    # Pad the list out to `total` with generated library names so the software
    # centre's per-package host counts look like a real fleet rather than 20
    # rows every host shares.
    for i in range(total - len(installed)):
        installed.append({'name': f'libdemo{i:03d}-0',
                          'version': f'1.{i % 12}.{i % 7}-1ubuntu2',
                          'arch': 'amd64'})
    n_up = rng.choices([0, 0, 1, 3, 7, 12, 23], k=1)[0]
    upgradable_names = [p['name'] for p in
                        rng.sample(installed[:len(_DEMO_INSTALLED_PACKAGES)],
                                   min(n_up, len(_DEMO_INSTALLED_PACKAGES)))]
    # More pending than the curated list has room for — top up from the padding.
    while len(upgradable_names) < n_up:
        upgradable_names.append(rng.choice(installed)['name'])
    # apt counts a kept-back package as pending, so the kept-back names are in the list.
    upgradable_names += _DEMO_KEPT_BACK.get(dev_id, [])
    return installed, sorted(set(upgradable_names))


def _demo_pkg_manager(dev_id):
    """The package manager the agent of this demo host would report: apt for the Debian family, apk for Alpine, brew
    for macOS and windows-update for Windows, the names the three agents send. It was left out, so every Patch Report
    row said "unknown" and the upgrade mode could not show that it applies to apt hosts only. The package INVENTORY
    below stays Debian-style for every agented host, which is a simplification of the demo and not the manager's story."""
    os_name = next((d['os'] for d in FAKE_DEVICES if d['id'] == dev_id), '').lower()
    if 'windows' in os_name:
        return 'windows-update'
    if 'macos' in os_name:
        return 'brew'
    if 'alpine' in os_name:
        return 'apk'
    return 'apt'


def _demo_sysinfo_packages(dev_id):
    """The per-device `sysinfo.packages` summary the heartbeat carries.

    Shape mirrors what safe_si persists: upgradable (int), security_updates
    (int), upgradable_names (list) and third_party ({manager: {count, names}}).
    """
    rng = _seeded_random(dev_id, 'packages-summary')
    _installed, names = _demo_package_inventory(dev_id)
    tp = {}
    for mgr, pool in _DEMO_THIRD_PARTY.items():
        k = rng.randint(0, len(pool))
        if k:
            picked = rng.sample(pool, k)
            tp[mgr] = {'count': len(picked), 'names': picked}
    out = {
        'manager':          _demo_pkg_manager(dev_id),
        'upgradable':       len(names),
        'security_updates': rng.randint(0, len(names)) if names else 0,
        'upgradable_names': names,
        'third_party':      tp,
    }
    # v7.4.9: what apt keeps back, as the agent sends it (names only, a subset of the pending list).
    if _DEMO_KEPT_BACK.get(dev_id):
        out['kept_back'] = list(_DEMO_KEPT_BACK[dev_id])
    # 8.0.2: the Windows and macOS agents report what their own update mechanism lists (the titles Windows Update offers and the Homebrew formulae that are
    # outdated), and the only third-party source of the Windows agent is winget; the Mac agent sends none. The counts are the ones the draws above gave, so
    # nothing that adds them up moves; the names no longer come from the Ubuntu list.
    manager = _demo_inventory_manager(dev_id)
    if manager:
        out['upgradable_names'] = list(_DEMO_PENDING_UPDATES[manager])
        out['upgradable'] = len(out['upgradable_names'])
        out['security_updates'] = min(out['security_updates'], out['upgradable'])
        out.pop('third_party', None)
        if manager == 'windows':
            out['third_party'] = {'winget': {'count': len(_DEMO_WINGET_UPDATES), 'names': list(_DEMO_WINGET_UPDATES)}}
    return out


# 8.0.2: what the agent of the Windows host and the agent of the Mac send to POST /api/packages. Both hosts carried the package list of an Ubuntu host until now, which
# neither agent can produce. The Windows agent reads the Uninstall keys of the registry: the name as the key spells it, the version, the architecture of the key, the
# publisher and the install date. The Mac agent reads the application bundles (the identifier is the bundle's) and, where Homebrew is installed, its formulae. The rows go
# through software_inventory.clean_list, the function the ingest cleans a list with, and the entry around them is the one the ingest writes.
_DEMO_INVENTORY_SKIPPED = {'windows': 41, 'macos': 0}     # entries the agent left out: updates and hidden components of the registry, a bundle with no readable Info.plist
_DEMO_WINDOWS_PROGRAMS = [
    # (name as the key spells it, version, publisher, architecture, days since the install date, None when the key has no date)
    ('7-Zip 24.08 (x64)', '24.08', 'Igor Pavlov', 'x64', 190),
    ('Adobe Acrobat (64-bit)', '24.005.20320', 'Adobe', 'x64', 41),
    ('Adobe Creative Cloud', '6.4.0.361', 'Adobe Inc.', 'x86', 150),
    ('Adobe Photoshop 2025', '26.0.0', 'Adobe Inc.', 'x64', 147),
    ('AnyDesk', '9.0.1', 'philandro Software GmbH', 'x86', 83),
    ('Docker Desktop', '4.35.1', 'Docker Inc.', 'x64', 62),
    ('Git', '2.47.1', 'The Git Development Community', 'x64', 77),
    ('Google Chrome', '130.0.6723.92', 'Google LLC', 'x64', 19),
    ('Microsoft 365 Apps for enterprise - en-us', '16.0.18025.20140', 'Microsoft Corporation', 'x64', 12),
    ('Microsoft Edge', '130.0.2849.80', 'Microsoft Corporation', 'x86', None),
    ('Microsoft Edge WebView2 Runtime', '130.0.2849.80', 'Microsoft Corporation', 'x86', None),
    ('Microsoft Update Health Tools', '5.72.0.0', 'Microsoft Corporation', 'x64', 330),
    ('Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.40.33810', '14.40.33810.0', 'Microsoft Corporation', 'x64', 120),
    ('Microsoft Visual C++ 2015-2022 Redistributable (x86) - 14.40.33810', '14.40.33810.0', 'Microsoft Corporation', 'x86', 120),
    ('Microsoft Visual Studio Code', '1.95.3', 'Microsoft Corporation', 'x64', 21),
    ('Microsoft Windows Desktop Runtime - 8.0.10 (x64)', '8.0.10.33929', 'Microsoft Corporation', 'x64', 95),
    ('Notepad++ (64-bit x64)', '8.7.1', 'Notepad++ Team', 'x64', 66),
    ('NVIDIA Graphics Driver 560.94', '560.94', 'NVIDIA Corporation', 'x64', 55),
    ('OpenVPN 2.6.12-I001', '2.6.12-I001', 'OpenVPN Inc.', 'x64', 140),
    ('PuTTY release 0.82 (64-bit)', '0.82.0.0', 'Simon Tatham', 'x64', 205),
    ('Python 3.12.7 (64-bit)', '3.12.7150.0', 'Python Software Foundation', 'x64', 48),
    ('Realtek High Definition Audio Driver', '6.0.9645.1', 'Realtek Semiconductor Corp.', 'x86', 410),
    ('Slack (Machine - MSI)', '4.41.105', 'Slack Technologies Inc.', 'x64', 30),
    ('VLC media player', '3.0.21', 'VideoLAN', 'x64', 101),
    ('Windows Driver Package - Intel (e1dexpress) Net', '12.19.2.45', '', 'x64', None),
    ('Windows Subsystem for Linux', '2.3.26.0', 'Microsoft Corporation', 'x64', 88),
    ('WinSCP 6.3.5', '6.3.5', 'Martin Prikryl', 'x86', 170),
    ('Zoom Workplace (64-bit)', '6.2.11.46951', 'Zoom Communications, Inc.', 'x64', 26),
]
_DEMO_MAC_APPLICATIONS = [
    # (name, version, bundle identifier)
    ('Activity Monitor', '10.14', 'com.apple.ActivityMonitor'),
    ('Adobe Acrobat', '24.005.20320', 'com.adobe.Acrobat.Pro'),
    ('Adobe Creative Cloud', '6.4.0.361', 'com.adobe.acc.AdobeCreativeCloud'),
    ('Adobe Photoshop 2025', '26.0.0', 'com.adobe.Photoshop'),
    ('App Store', '3.0', 'com.apple.AppStore'),
    ('Calendar', '15.0', 'com.apple.iCal'),
    ('Docker', '4.35.1', 'com.docker.docker'),
    ('Figma', '124.7.4', 'com.figma.Desktop'),
    ('Google Chrome', '131.0.6778.86', 'com.google.Chrome'),
    ('Keynote', '14.2', 'com.apple.iWork.Keynote'),
    ('Mail', '16.0', 'com.apple.mail'),
    ('Microsoft Excel', '16.90', 'com.microsoft.Excel'),
    ('Microsoft Outlook', '16.90', 'com.microsoft.Outlook'),
    ('Microsoft PowerPoint', '16.90', 'com.microsoft.Powerpoint'),
    ('Microsoft Word', '16.90', 'com.microsoft.Word'),
    ('Notes', '4.11', 'com.apple.Notes'),
    ('Safari', '18.1', 'com.apple.Safari'),
    ('Slack', '4.41.105', 'com.tinyspeck.slackmacgap'),
    ('System Settings', '15.2', 'com.apple.systempreferences'),
    ('Terminal', '2.14', 'com.apple.Terminal'),
    ('The Unarchiver', '4.3.8', 'cx.c3.theunarchiver'),
    ('Visual Studio Code', '1.95.3', 'com.microsoft.VSCode'),
    ('WireGuard', '1.0.16', 'com.wireguard.macos'),
    ('Xcode', '16.1', 'com.apple.dt.Xcode'),
    ('zoom.us', '6.2.11', 'us.zoom.xos'),
]
_DEMO_MAC_BREW = [
    # (formula, version), the way `brew list --versions` prints them
    ('ffmpeg', '7.1_3'), ('gh', '2.62.0'), ('git', '2.47.1'), ('jq', '1.7.1'), ('node', '23.2.0'), ('openssl@3', '3.4.0'),
    ('python@3.13', '3.13.0_1'), ('wget', '1.25.0'),
]
# The pending updates the two agents list: Windows Update titles, and the Homebrew formulae above that are outdated (so each name is one the host has). The Windows agent
# counts the Defender definition updates apart (windows_host.is_definition_update), so none of these titles is one. The winget ids are the third-party updates the Windows
# agent adds; the demo's Chrome and Docker are the ones that are behind.
_DEMO_PENDING_UPDATES = {
    'windows': ['2024-11 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5046617)',
                '2024-11 .NET 8.0.11 Security Update for x64 Client (KB5046691)',
                'Windows Malicious Software Removal Tool x64 - v5.130 (KB890830)'],
    'macos': ['ffmpeg', 'gh', 'git', 'jq', 'node', 'openssl@3', 'wget'],
}
_DEMO_WINGET_UPDATES = ['Google.Chrome', 'Docker.DockerDesktop']


def _demo_inventory_manager(dev_id) -> str:
    """'windows' or 'macos' for a demo host whose agent sends a list of applications (software_inventory), '' for a host with the packages of a distribution."""
    os_name = next((d['os'] for d in FAKE_DEVICES if d['id'] == dev_id), '').lower()
    if 'windows' in os_name:
        return 'windows'
    if 'macos' in os_name:
        return 'macos'
    return ''


def _inventory_engine():
    """(software_inventory, cve_scanner) from the checkout the seeder sits in. The list a Windows or macOS host sends is cleaned by the first and filed under the hash of the
    second, as `handle_packages_submit` does it, so the demo's lists are what the ingest would keep. Both are pure; the directory is on the path while they load."""
    import importlib
    sys.path.insert(0, str(_CGI_DIR))
    try:
        return importlib.import_module('software_inventory'), importlib.import_module('cve_scanner')
    finally:
        sys.path.remove(str(_CGI_DIR))


def _demo_app_rows(manager) -> list:
    """The list the agent of a Windows host ('windows') or of a Mac ('macos') sends, as the server keeps it."""
    inventory, _scanner = _inventory_engine()
    if manager == 'windows':
        raw = [dict({'name': n, 'version': v, 'arch': arch, 'manager': 'windows'},
                    **({'publisher': pub} if pub else {}), **({'installed': _iso_in_days(-ago)} if ago is not None else {}))
               for n, v, pub, arch, ago in _DEMO_WINDOWS_PROGRAMS]
        raw.sort(key=lambda r: (r['name'].lower(), r['version'], r['arch']))
    else:
        raw = ([{'name': n, 'version': v, 'manager': 'macos', 'id': ident} for n, v, ident in _DEMO_MAC_APPLICATIONS]
               + [{'name': n, 'version': v, 'manager': 'brew'} for n, v in _DEMO_MAC_BREW])
        raw.sort(key=lambda r: (r['name'].lower(), r['version'], r['manager'], r.get('id', '')))
    return inventory.clean_list(raw, manager)


def build_packages() -> dict:
    """Per-device installed-package inventory → packages.json.

    v7.0.2: this wrote ``{last_updated, ecosystem, count, upgradable:[3-tuples]}``
    and the store's own writer (``handle_packages_submit``) writes
    ``{hash, collected_at, ecosystem, pkg_manager, count, packages:[{name,version,
    arch}], os_id, version_id}``. Every consumer reaches for
    ``(entry or {}).get('packages') or []`` — the software centre, inventory
    search, software metering, the patch-snapshot diff/enforce pass, EOL
    detection and the software-policy evaluation — so all six read an empty list
    off a store that looked populated. Nothing anywhere read ``upgradable``.

    8.0.2: the Windows host and the Mac hold the list their agents send (programs, or applications
    and Homebrew packages), with no ecosystem and no os-release, as the ingest stores such a list.
    """
    out = {}
    for dev in FAKE_DEVICES:
        if dev['agentless']:
            continue
        manager = _demo_inventory_manager(dev['id'])
        if manager:
            _inventory, scanner = _inventory_engine()
            rows = _demo_app_rows(manager)
            out[dev['id']] = {
                'hash':         scanner.packages_hash(rows),
                'collected_at': _demo_packages_collected_at(dev['id']),
                'ecosystem':    scanner.detect_ecosystem({}, manager) or '',
                'pkg_manager':  manager,
                'count':        len(rows),
                'packages':     rows,
                'os_id':        '',
                'version_id':   '',
                'skipped':      _DEMO_INVENTORY_SKIPPED[manager],
            }
            continue
        installed, _up = _demo_package_inventory(dev['id'])
        kernel_rows, kernel_report = _demo_kernel(dev['id'])
        if kernel_rows:
            installed = installed[:-len(kernel_rows)] + kernel_rows     # 8.0.2: in place of the last generated names, so the list is as long as it was
        blob = '\n'.join(f"{p['name']}={p['version']}" for p in installed)
        out[dev['id']] = {
            'hash':         hashlib.sha256(blob.encode()).hexdigest(),
            'collected_at': _demo_packages_collected_at(dev['id']),
            # ecosystem + count let the CVE report mark the host "scanned"
            # (without an ecosystem it reads as "unsupported"). 8.0.1: the name the store's writer
            # gives an Ubuntu host (it said 'deb', which no scan writes), and the mark of a list
            # that names source packages, so the host view does not ask for an agent update.
            'ecosystem':    'Ubuntu',
            'pkg_manager':  'apt',
            'count':        len(installed),
            'packages':     installed,
            'os_id':        'ubuntu',
            'version_id':   '22.04',
            'sources':      True,
        }
        if kernel_report:
            out[dev['id']]['kernel'] = kernel_report     # 8.0.2: the kernel the agent runs and the images it holds (cve_scanner.kernel_report)
    return out


def _demo_packages_collected_at(dev_id) -> int:
    """When the list of a host arrived: a drawn time in the last hour, the same for the list and for what the policy found in it (the ingest evaluates the policy as the list lands)."""
    return now() - _seeded_random(dev_id, 'packages-meta').randint(60, 3600)


# ─── 8.0.2, second half: the Windows host, the Linux agent and what a scan says it checked ───────────────────────────────────────────────────────────
#
# The first half gave the Windows host and the Mac the lists their agents send. This is the rest of what the 8.0.2 agents report and what the server keeps of it. For the Windows host:
# its build, its file shares and TPM, the state of its Windows Update search, the Defender definition updates that the pending count leaves out, what starts by itself and what
# changed in it, a registry check, and a rule on the event log with the failed logons that fired it. For the Linux hosts: when the package lists were refreshed, what the agent can see,
# and the kernel a host runs. For the scans: which packages each one checked. A row is what the server's own producer writes. The pure functions of the server are called here where
# there are some (windows_host, persistence, checks, agent_capabilities, pkg_refresh, cve_scanner), and the rest follows the code path that writes the row.
# tests/test_demo_seed_coverage.py reads each one back through the real handlers and holds it to the real agent function and to the real scan.

# the first release whose agents send any of this: a host on an older agent has none of it
_AGENT_SECOND_HALF = (8, 0, 2)
# Two hosts run the current agent where the draw of build_devices gave them an older one: the Windows host, whose agent sends everything above, and the hypervisor, which reports the
# kernel it runs. The draw is made first, so no other host changes.
_DEMO_AGENT_UPDATED = ('wks01', 'pmx01')


def _server_module(name):
    """A module of server/cgi-bin from the checkout the seeder sits in, for the pure functions the server writes these rows with. The directory is on the path while it loads."""
    import importlib
    sys.path.insert(0, str(_CGI_DIR))
    try:
        return importlib.import_module(name)
    finally:
        sys.path.remove(str(_CGI_DIR))


def _version_tuple(version) -> tuple:
    try:
        return tuple(int(part) for part in str(version or '').split('.')[:3])
    except ValueError:
        return ()


# What the Windows agent reads about the host itself, as it sends it (client/remotepower-agent-win.py: get_win_build, _parse_smb_shares, _parse_tpm); windows_host cleans each the
# way the heartbeat does. 24H2 is build 26100, and Windows 11 still writes "Windows 10 Pro" into ProductName, which is why the family comes from the build. The revision is the
# October 2024 cumulative update: the first half's pending updates start with the one for November (KB5046617), so the host still needs what it lists. The shares are the two an
# operator made and the three the system makes (ADMIN$, C$, IPC$: counted and not listed). The kernel is what the Windows agent sends for it, the build string.
_DEMO_WIN_BUILD = {'build': '26100', 'ubr': 2033, 'display_version': '24H2', 'edition': 'Professional', 'product': 'Windows 10 Pro', 'installation_type': 'Client'}
_DEMO_WIN_SHARES = {'count': 2, 'admin_count': 3, 'items': [
    {'name': 'Public', 'path': 'C:\\Users\\Public', 'description': '', 'encrypted': False},
    {'name': 'Scans', 'path': 'C:\\Scans', 'description': 'Scanner inbox', 'encrypted': True},
]}
_DEMO_WIN_TPM = {'present': True, 'ready': True, 'enabled': True, 'spec': '2.0'}
_DEMO_WIN_KERNEL = '10.0.26100'
_DEMO_DEFINITION_UPDATES = 1      # one Defender definition update (KB2267602) waits, and the count of pending updates leaves it out
# What the search says of the three pending updates above (client/remotepower-agent-win.py: _parse_wu_detail): the KB numbers Windows Update lists, how serious Microsoft rates
# each, its categories and the size of the download. The cumulative update has not been downloaded yet; the two others have. The history is what the host did before: the October
# cumulative and .NET updates went in nine days ago, the monthly removal tool a week before, and an update for the feature release failed three weeks ago.
_DEMO_WU_UPDATES = [
    {'kb': ['5046617'], 'severity': 'critical', 'categories': ['Security Updates', 'Windows 11'], 'size': 362144000, 'downloaded': False},
    {'kb': ['5046691'], 'severity': 'important', 'categories': ['Security Updates', '.NET'], 'size': 71500000, 'downloaded': True},
    {'kb': ['890830'], 'severity': 'unspecified', 'categories': ['Update Rollups'], 'size': 57000000, 'downloaded': True},
]
_DEMO_WU_HISTORY = [      # (title, KB, seconds before the report, result)
    ('2024-10 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5044284)', '5044284', 9 * 86400, 'succeeded'),
    ('2024-10 .NET 8.0.10 Security Update for x64 Client (KB5044361)', '5044361', 9 * 86400 - 120, 'succeeded'),
    ('Windows Malicious Software Removal Tool x64 - v5.129 (KB890830)', '890830', 16 * 86400, 'succeeded'),
    ('Update for Windows 11 Version 24H2 (KB5043080)', '5043080', 23 * 86400, 'failed'),
]


def _demo_windows_signals(rec):
    """What the 8.0.2 Windows agent adds to the system information of the host, as the heartbeat keeps it: the build, the shares, the TPM, the Defender definition updates counted
    apart, and the state of the last Windows Update search (it worked, a moment before the package report that carries the count)."""
    wh = _server_module('windows_host')
    si = rec['sysinfo']
    si['win_build'] = wh.clean_win_build(_DEMO_WIN_BUILD)
    si['shares'] = wh.clean_shares(_DEMO_WIN_SHARES)
    si['tpm'] = wh.clean_tpm(_DEMO_WIN_TPM)
    si['kernel'] = _DEMO_WIN_KERNEL
    si['packages']['definition_updates'] = _DEMO_DEFINITION_UPDATES
    reported = si['pkg_scan_ts']
    si['wu_search'] = wh.clean_search_state({'at': reported - 25, 'ok': True, 'source': 'windows-update-agent', 'error_class': ''}, reported)
    si['wu_detail'] = wh.clean_wu_detail({
        'updates': [dict(row, title=title) for row, title in zip(_DEMO_WU_UPDATES, _DEMO_PENDING_UPDATES['windows'])],
        'history': [{'title': title, 'kb': [kb], 'at': reported - ago, 'result': result, 'operation': 'install'} for title, kb, ago, result in _DEMO_WU_HISTORY],
    })


# What starts by itself on the host. The agent lists five places (client/remotepower-agent-win.py: collect_persistence) and the server keeps the last list with a log of what changed
# since the first one (persistence.py). The first list is the baseline and raises nothing. Five hours ago the list changed: a Run entry that points into a folder every user can write
# to and a file in the startup folder of a profile came in, and the first-run entry of OneDrive went away. The first two raised the one alert of the hour (the removal never does),
# and the list read since then is the same.
_DEMO_PERSIST_AT = (6 * 86400, 5 * 3600, 11 * 60)        # seconds before the seed: the first list, the one that changed, the latest
_DEMO_PERSIST_TASKS = [
    ['\\', 'Adobe Acrobat Update Task', '"C:\\Program Files (x86)\\Common Files\\Adobe\\ARM\\1.0\\AdobeARM.exe"'],
    ['\\', 'AdobeGCInvoker-1.0', '"C:\\Program Files (x86)\\Common Files\\Adobe\\AdobeGCClient\\AGCInvokerUtility.exe"'],
    ['\\', 'GoogleUpdateTaskMachineCore{8A69D345-D564-463C-AFF1-A69D9E530F96}', '"C:\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe" /c'],
    ['\\', 'GoogleUpdateTaskMachineUA{0B1F6D2C-4E3A-4C85-9A57-1D8E2F7C3B64}', '"C:\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe" /ua /installsource scheduler'],
    ['\\', 'OneDrive Standalone Update Task-S-1-5-21-3623811015-3361044348-30300820-1013', '%localappdata%\\Microsoft\\OneDrive\\OneDriveStandaloneUpdater.exe'],
]


def _demo_persist_snapshot(changed) -> dict:
    """The snapshot the agent sends, before (`changed` false) or after the change: each of the five places is {ok, cut, items} and an item is [place, name, what it runs]."""
    run = [
        ['Run', 'AdobeAAMUpdater-1.0', '"C:\\Program Files (x86)\\Common Files\\Adobe\\OOBE\\PDApp\\UWA\\UpdaterStartupUtility.exe"'],
        ['Run', 'RtkAudUService', '"C:\\Windows\\System32\\DriverStore\\FileRepository\\realtekservice.inf_amd64_5d3c6a1e8b2f4c07\\RtkAudUService64.exe" -background'],
        ['Run', 'SecurityHealth', '%windir%\\system32\\SecurityHealthSystray.exe'],
    ]
    startup = []
    if changed:
        run.append(['Run', 'WinSysHelper', '"C:\\Users\\Public\\Libraries\\syshelper.exe" -silent'])
        startup.append(['User alice', 'Backup Sync.lnk', '1319 bytes'])
    else:
        run.append(['Run (32-bit)', 'OneDriveSetup', '"C:\\Windows\\SysWOW64\\OneDriveSetup.exe" /thfirstsetup'])
    return {'v': 1,
            'run': {'ok': True, 'cut': False, 'items': run},
            'winlogon': {'ok': True, 'cut': False, 'items': [['Winlogon', 'Shell', 'explorer.exe'], ['Winlogon', 'Userinit', 'C:\\Windows\\system32\\userinit.exe,']]},
            'services': {'ok': True, 'cut': False, 'items': []},
            'tasks': {'ok': True, 'cut': False, 'items': [list(t) for t in _DEMO_PERSIST_TASKS]},
            'startup': {'ok': True, 'cut': False, 'items': startup}}


def _demo_persistence(name) -> tuple:
    """(the row of persistence.json, the payload of the alert it raised): the three lists go through the steps `_persistence_ingest` takes for each one it receives (clean, compare,
    log, mark what the alert sent), so the row is the one the heartbeats would have written, and the payload is the one the alert was sent with."""
    P = _server_module('persistence')
    t = now()
    rec, payload = {}, None
    for changed, ago in ((False, _DEMO_PERSIST_AT[0]), (True, _DEMO_PERSIST_AT[1]), (True, _DEMO_PERSIST_AT[2])):
        at = t - ago
        rec, _added, _removed = P.apply_snapshot(rec, P.clean_snapshot(_demo_persist_snapshot(changed)), at)
        over = dict(rec.get('over') or {})
        due, gone = P.due_alert(rec, at)
        if due or gone:
            P.mark_alerted(rec, due, gone, at)
        if due:
            payload = dict(P.alert_payload(due, over), device_id='wks01', name=name)
    return rec, payload


def build_persistence() -> dict:
    """What starts by itself on the Windows host, and what changed in it → persistence.json (8.0.2): {host: {v, ts, baseline, alert_ts, inv, log}}, kept the way the heartbeat
    keeps it (persistence.apply_snapshot). Only a Windows agent sends it."""
    return {'wks01': _demo_persistence('design-win11')[0]}


# 8.0.2 (G20): the CVEs the NVD lists for the applications of the Windows host → winapp_cves.json. The result is the one the sweep works out (winapp_cve.evaluate_host) from the host's own
# list and the answer of the NVD for each program on it; the answer here is five records the demo makes up (ids CVE-2099-nnnn, so that none is taken for a real finding) and, for the
# other programs of the catalog, an answer that holds records and none that applies. The demo asks the NVD for nothing.
_DEMO_WINAPP_RECORDS = (
    # (vendor, product, id, CVSS v3 severity, the first version that is fixed)
    ('google', 'chrome', 'CVE-2099-1001', 'HIGH', '131.0.6778.69'),
    ('google', 'chrome', 'CVE-2099-1002', 'MEDIUM', '131.0.6778.85'),
    ('7-zip', '7-zip', 'CVE-2099-1003', 'HIGH', '24.09'),
    ('docker', 'docker_desktop', 'CVE-2099-1004', 'MEDIUM', '4.36.0'),
    ('putty', 'putty', 'CVE-2099-1005', 'LOW', '0.83'),
)


def build_winapp_cves() -> dict:
    """{hosts: {wks01: the result}, feed: the state of the download}: how many of the Windows host's programs the check could read, and the CVEs of the ones on its list."""
    W = _server_module('winapp_cve')
    rows = _demo_app_rows('windows')
    fetched = now() - 3 * 3600
    feeds = {}
    for row in rows:
        entry = W.catalog_entry(row['name'], row.get('publisher'))
        if entry is not None:
            feeds.setdefault(entry.key, {'vendor': entry.vendor, 'product': entry.product, 'fetched_at': fetched, 'tried_at': fetched, 'error': '', 'total': 1, 'cves': []})
    for vendor, product, ident, severity, fixed in _DEMO_WINAPP_RECORDS:
        record = {'id': ident, 'vulnStatus': 'Analyzed', 'metrics': {'cvssMetricV31': [{'type': 'Primary', 'cvssData': {'baseSeverity': severity}}]},
                  'configurations': [{'nodes': [{'operator': 'OR', 'negate': False, 'cpeMatch': [
                      {'vulnerable': True, 'criteria': f'cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*', 'versionEndExcluding': fixed}]}]}]}
        feed = feeds[f'{vendor}:{product}']
        feed['cves'].append(W.reduce_cve(record, vendor, product))
        feed['total'] += 1
    result = W.evaluate_host(rows, feeds)
    result.update(at=now() - 1200, stamp='demo', name='design-win11', cut=False, feed_at=fetched)
    return {'hosts': {'wks01': result}, 'feed': {'last_run': now() - 1200, 'last_ok': fetched, 'last_error': '', 'wanted': len(feeds), 'cached': len(feeds)}}


# Failed logons on the Windows host. A rule on the event log reads the Security log through wevtutil and the agent writes each event as one line built from the event's own fields
# (`_winevt_line`), so a pattern that starts at the left edge is not matched by a name someone typed. Twelve of them arrived in one report from a laptop that is not one of the
# hosts, going through the names a password guess starts with, and the fleet-wide rule "Failed logons, 10 or more in one report" (the one the Add rule dialog offers) fired once.
# Lines: (seconds before the last one, record id, the user name that was tried, the sub status: 0xc0000064 is a name that does not exist, 0xc000006a a wrong password).
_DEMO_LOGON_UNIT = 'eventlog.Security.4625'
_DEMO_LOGON_ENDED_AGO = 52 * 60            # the last failed logon of the burst
_DEMO_LOGON_REPORTED_AFTER = 38            # the agent sends what it read at its next check-in
_DEMO_LOGON_FROM = {'source': '10.0.3.57', 'type': '3', 'status': '0xc000006d', 'domain': 'DESIGN-WIN11', 'workstation': 'DESKTOP-9QK3F2L'}
_DEMO_LOGON_BURST = (
    (150, 48211, 'administrator', '0xc0000064'), (138, 48212, 'admin', '0xc0000064'), (127, 48214, 'guest', '0xc0000064'), (113, 48215, 'design', '0xc000006a'),
    (98, 48217, 'alice', '0xc000006a'), (90, 48218, 'bob', '0xc0000064'), (77, 48220, 'finance', '0xc0000064'), (61, 48221, 'svc-backup', '0xc0000064'),
    (48, 48223, 'scanner', '0xc0000064'), (33, 48224, 'user', '0xc0000064'), (21, 48226, 'test', '0xc0000064'), (9, 48227, 'backup', '0xc0000064'),
)
# the rule as the dialog's "Failed logons (4625), 10 or more in one report" saves it (app-logs.js: LOG_RULE_TEMPLATES), and what the server adds when it stores a fleet-wide rule
_DEMO_EVENT_RULE = {'unit': _DEMO_LOGON_UNIT, 'pattern': '^\\[4625\\] failed logon', 'threshold': 10, 'severity': 'WARN',
                    'display_template': '{device}: {count} failed logons in one report. Latest: {sample0}'}


def _demo_logon_lines() -> list:
    """[(time, line)] for the burst, oldest first, each line as the agent writes it for event 4625."""
    f = _DEMO_LOGON_FROM
    out = []
    for ago, rid, user, sub in _DEMO_LOGON_BURST:
        line = ('[4625] failed logon rid=%d source=%s type=%s status=%s substatus=%s user="%s" domain="%s" workstation="%s"'
                % (rid, f['source'], f['type'], f['status'], sub, user, f['domain'], f['workstation']))
        out.append((now() - _DEMO_LOGON_ENDED_AGO - ago, line))
    return out


def _demo_event_rule() -> dict:
    return dict(_DEMO_EVENT_RULE, id=_stable_hex('log-rule', 'failed-logons', nbytes=8), created_by='alice', created_at=now() - 86400 * 9)


def _demo_logon_alert(name) -> tuple:
    """(the title and the payload of the log alert the burst raised): the payload `handle_log_submit` fires with for a fleet-wide rule, and the title `_alert_title` makes of it with
    the rule's own template. The inbox keeps the keys its whitelist names, which leaves out the scope and the template."""
    lines = [line for _ts, line in _demo_logon_lines()]
    payload = {'device_id': 'wks01', 'name': name, 'unit': _DEMO_LOGON_UNIT, 'pattern': _DEMO_EVENT_RULE['pattern'], 'count': len(lines), 'sample': lines[:3], 'acked': 0,
               'severity': _DEMO_EVENT_RULE['severity']}
    said = _DEMO_EVENT_RULE['display_template'].replace('{device}', name).replace('{count}', str(len(lines))).replace('{sample0}', lines[0])[:280]
    return ('Log alert on %s: %s' % (name, said))[:256], payload


def _demo_second_half_alert_specs() -> list:
    """The two alerts of the Windows host that the first half did not have, in the form build_alerts takes: (event, severity, host, title, payload, acknowledged by, resolved by, seconds
    ago). The title of the persistence alert is the one `_alert_title` gives, and both payloads hold the keys the inbox keeps (`_record_alert`)."""
    _rec, payload = _demo_persistence('design-win11')
    n = payload['count']
    title = 'New startup %s on design-win11' % ('entry' if n == 1 else 'entries')
    log_title, log_payload = _demo_logon_alert('design-win11')
    return [
        ('persistence_added', 'medium', 'wks01', title, payload, None, None, _DEMO_PERSIST_AT[1]),
        ('log_alert', 'medium', 'wks01', log_title, log_payload, None, None, _DEMO_LOGON_ENDED_AGO - _DEMO_LOGON_REPORTED_AFTER),
    ]


def _demo_persistence_feed_event() -> dict:
    """The entry the activity feed holds for the persistence alert: what `_record_fleet_event` keeps of the same payload (the first line of the sample, and not the rest)."""
    _rec, payload = _demo_persistence('design-win11')
    kept = {k: payload[k] for k in ('device_id', 'name', 'detail', 'count') if k in payload}
    kept['sample'] = payload['sample'][:1]
    return {'ts': now() - _DEMO_PERSIST_AT[1], 'event': 'persistence_added', 'payload': kept}


def _demo_logon_feed_event() -> dict:
    """The entry the activity feed holds for the log alert: what `_record_fleet_event` keeps of the same payload (the first line of the sample, and not the rest). The handler records
    one for every log alert it raises, at the time of the report."""
    _title, payload = _demo_logon_alert('design-win11')
    kept = {k: payload[k] for k in ('device_id', 'name', 'unit', 'severity', 'pattern', 'acked', 'count')}
    kept['sample'] = payload['sample'][:1]
    return {'ts': now() - (_DEMO_LOGON_ENDED_AGO - _DEMO_LOGON_REPORTED_AFTER), 'event': 'log_alert', 'payload': kept}


def _demo_event_log_buffer() -> dict:
    """The units of the Windows host in log_watch.json: the failed logons, in the form handle_log_submit stores a line ({ts, line, sig}, the signature of the line)."""
    rows = [{'ts': ts, 'line': line, 'sig': hashlib.sha1(line.encode('utf-8', errors='replace'), usedforsecurity=False).hexdigest()[:16]} for ts, line in _demo_logon_lines()]
    return {'units': {_DEMO_LOGON_UNIT: rows}, 'updated_at': now() - _DEMO_LOGON_ENDED_AGO + _DEMO_LOGON_REPORTED_AFTER}


# Two Windows registry checks, applied from the catalog to the hosts tagged windows the way the Checks page's "apply" does it (api.handle_check_baselines_apply): the check's
# own fields and the five of its definition, and `kind: protect` for a hardening template. The host has the value NTLM level 5 asks for, and keeps 10 cached logons where the check
# allows 4. The agent reports each as {status, output} under the check's id, and the output is what `_eval_registry_check` writes.
_DEMO_REGISTRY_TEMPLATES = ('win_ntlm_level_5', 'win_cached_logons_max_4')
_DEMO_REGISTRY_FIRST_ID = 5          # ck_00001 to ck_00004 are the first four checks of the demo
_DEMO_REGISTRY_RESULTS = {
    'ck_00005': ('ok', 'LmCompatibilityLevel = 5'),
    'ck_00006': ('critical', 'CachedLogonsCount = 10, expected at most 4'),
}


def _demo_registry_checks() -> list:
    checks = _server_module('checks')
    catalog = {t['id']: t for t in checks.CHECK_BASELINE_CATALOG}
    rows = []
    for n, template_id in enumerate(_DEMO_REGISTRY_TEMPLATES, start=_DEMO_REGISTRY_FIRST_ID):
        t = catalog[template_id]
        row = {'id': f'ck_{n:05d}', 'name': t['name'], 'type': t['type'], 'param': t['param'], 'target_kind': 'tag', 'target': 'windows', **t['extras']}
        if checks.baseline_kind(t.get('cat', '')) == 'protect':
            row['kind'] = 'protect'
        rows.append(row)
    return rows


def _demo_custom_checks() -> list:
    """Every custom check of the demo: the four of the first release that has them and the two registry checks of the Windows host."""
    return list(_DEMO_CUSTOM_CHECKS) + _demo_registry_checks()


# When each Linux host last refreshed its package lists, and how it went (sysinfo.pkg_refresh, written by the agent: {at, status, source, error_class}). Only a host on the 8.0.2
# agent has one. nginx.lab refreshed twelve minutes ago and read the pending updates again straight after. jellyfin.lab could not reach its repositories yesterday. home-assistant.lab
# runs its agent in a container, which never refreshes the lists of its host (the agent says so: unsupported, a container). The other hosts of the 8.0.2 agent were never asked, and
# backup.lab is in audit mode, which refuses the command, so the card says Never for them. The demo has no Arch host, which is where "no safe way" comes from.
_DEMO_PKG_REFRESH = {
    'ng01': (12 * 60, 'ok', 'apt', ''),
    'jf01': (26 * 3600, 'failed', 'apt', 'network'),
    'ha01': (2 * 86400 + 3 * 3600, 'unsupported', '', 'container'),
}
# What the agent of each Linux host on the 8.0.2 agent can see (sysinfo.capabilities, collect_capabilities, cleaned by agent_capabilities; the agent sends it with every full report, so
# every such host has one, the hypervisor that was moved to the 8.0.2 agent for its kernel report included). The tools are what the host's own data says it has: the
# firewall it runs (ufw, iptables, nft), docker where it has compose projects, smartctl where it has SMART disks, dmidecode where it has the DMI tables, sensors where it has
# temperatures, fail2ban where fail2ban runs, oscap where it has compliance scans. The agent of home-assistant.lab runs in a container with the image's few tools, as a user that is not
# root, and sees the host through the mapped paths. nginx.lab runs fail2ban whose log its agent cannot open.
_DEMO_CAPABILITIES = {
    'fw01': {'root': True, 'container': False, 'init': 'systemd', 'distro': 'debian', 'python': '3.11.2',
             'present': ('ss', 'lsblk', 'iptables', 'journalctl', 'systemctl', 'apt', 'fail2ban-client'),
             'logs': (('f2b', '/var/log/fail2ban.log', True),)},
    'gt01': {'root': True, 'container': False, 'init': 'systemd', 'distro': 'debian', 'python': '3.11.2',
             'present': ('ss', 'smartctl', 'lsblk', 'iptables', 'journalctl', 'systemctl', 'docker', 'apt', 'dmidecode', 'sensors'), 'logs': ()},
    'ng01': {'root': True, 'container': False, 'init': 'systemd', 'distro': 'ubuntu', 'like': 'debian', 'python': '3.12.3',
             'present': ('ss', 'lsblk', 'ufw', 'journalctl', 'systemctl', 'docker', 'apt', 'needrestart', 'fail2ban-client', 'oscap'),
             'logs': (('web', '/var/log/nginx/access.log', True), ('err', '/var/log/nginx/error.log', True), ('f2b', '/var/log/fail2ban.log', False))},
    'jf01': {'root': True, 'container': False, 'init': 'systemd', 'distro': 'ubuntu', 'like': 'debian', 'python': '3.12.3',
             'present': ('ss', 'lsblk', 'ufw', 'journalctl', 'systemctl', 'apt', 'docker'), 'logs': ()},
    'ha01': {'root': False, 'container': True, 'init': 'init', 'distro': 'alpine', 'python': '3.15.0',
             'mapped': ('/etc', '/proc', '/sys', '/var/lib', '/var/log'), 'present': ('ss', 'smartctl', 'lsblk', 'apt'), 'logs': ()},
    'bk01': {'root': True, 'container': False, 'init': 'systemd', 'distro': 'debian', 'python': '3.11.2',
             'present': ('ss', 'smartctl', 'lsblk', 'nft', 'journalctl', 'systemctl', 'apt', 'sensors'), 'logs': ()},
    'pmx01': {'root': True, 'container': False, 'init': 'systemd', 'distro': 'debian', 'python': '3.11.2',
              'present': ('ss', 'smartctl', 'lsblk', 'nft', 'journalctl', 'systemctl', 'apt', 'dmidecode', 'sensors', 'oscap'), 'logs': ()},
}


def _demo_capabilities(spec) -> dict:
    """The report of one host as the agent builds it, cleaned by the server the way the heartbeat cleans it."""
    caps = _server_module('agent_capabilities')
    raw = {'root': spec['root'], 'container': spec['container'], 'init': spec['init'], 'distro': spec['distro'],
           'tools': {k: k in spec['present'] for k in caps.TOOL_KEYS},
           'logs': [{'kind': kind, 'path': path, 'readable': readable} for kind, path, readable in spec['logs']],
           'agent': {'version': CURRENT_VERSION, 'python': spec['python']}}
    if spec.get('like'):
        raw['like'] = spec['like']
    if spec.get('mapped'):
        raw['mapped'] = list(spec['mapped'])
    return caps.clean(raw)


def _demo_linux_signals(dev, rec):
    """The package list refresh and the capabilities report of a Linux host whose agent sends them."""
    si = rec['sysinfo']
    refresh = _DEMO_PKG_REFRESH.get(dev['id'])
    if refresh:
        ago, status, source, error_class = refresh
        record = _server_module('pkg_refresh').clean({'at': now() - ago, 'status': status, 'source': source, 'error_class': error_class}, now())
        si['pkg_refresh'] = record
        if status == 'ok':
            si['pkg_scan_ts'] = record['at'] + 45         # a refresh that worked is followed by a read of what is pending, on the next check-in
    if dev['id'] in _DEMO_CAPABILITIES:
        si['capabilities'] = _demo_capabilities(_DEMO_CAPABILITIES[dev['id']])


# The release a Linux host runs, as the os-release of its last package report names it. The server keeps it with the host (`os_release` of the record, written when the report comes in) and the
# verdict on the operating system reads it first. The package lists of the demo are one generic list for the scan, so the release each host is shown with is set here from its OS text.
# pihole.lab is the old Raspberry Pi: its image is built on Debian 11, a release whose security updates have ended, which is the Linux example of an operating system that is no longer
# supported (the Windows laptop is the other one).
# What the chassis probe of the Linux agent says (the DMI class; a virtual machine says nothing): the hypervisor, the NAS, the firewall and the backup host are servers, the media host a mini PC.
_DEMO_CHASSIS = {'pmx01': 'server', 'tnas': 'server', 'fw01': 'server', 'bk01': 'server', 'jf01': 'mini-pc'}
_DEMO_OS_RELEASE = {'Debian 12': ('debian', '12'), 'Ubuntu 24.04 LTS': ('ubuntu', '24.04'), 'Alpine 3.23': ('alpine', '3.23'), 'Raspberry Pi OS': ('debian', '11')}


def _demo_record_fidelity(dev, rec):
    """What a host's record holds beyond the first draw of build_devices: the release (`os_release`), and the volumes as the agent of each system names them. A Linux agent reports
    `inode_percent` and `ro` for each local volume and `stalled` for a share that does not answer; the Windows agent names a volume `C:\\` with its file system; the macOS agent's data
    volume is `/System/Volumes/Data`. No draw from the host's own generator, so the numbers of the demo stay as they were."""
    if dev.get('agentless'):
        return
    si = rec.get('sysinfo') or {}
    mounts = [m for m in si.get('mounts') or [] if isinstance(m, dict)]
    system = (dev.get('os') or '').lower()
    if 'windows' in system or 'macos' in system:
        # the interface as the agent names it (`Ethernet` on a Windows laptop, `en0` on a Mac) with the address and MAC the host has, and the counters of that interface; and the arm report of the one canary file
        iface, canary = (('Ethernet', 'C:\\Users\\design\\Documents\\passwords.txt') if 'windows' in system else ('en0', '/Users/mette/Documents/passwords.txt'))
        si['network'] = [{'iface': iface, 'ip': dev['ip'], 'mac': dev['mac']}]
        for row in si.get('network_io') or []:
            row['iface'] = iface
        si['canary_status'] = [{'path': canary, 'state': 'armed', 'detail': ''}]
        # 8.0.2: the small facts the Windows and macOS agents send now: the answer of the default gateway (the router of the workstation network, in the subnet of the host), who is
        # logged in, the USB devices a person plugs into a laptop (the devices Apple builds in are not listed) and, from the Windows agent only, whether the clock is synchronised
        # (the Mac sends none: macOS has no read-only answer). Fixed values and no draw from the host's own generator, so the numbers of the demo stay as they were.
        windows = 'windows' in system
        si['gateway'] = {'ip': '10.0.3.1', 'reachable': True, 'latency_ms': 1.8 if windows else 2.6}
        si['logged_in'] = ['design' if windows else 'mette']
        si['usb'] = ({'046d:c548': 'Logitech Bolt Receiver', '0781:5583': 'SanDisk Ultra Fit'} if windows
                     else {'1050:0407': 'Yubico YubiKey OTP+FIDO+CCID', '0bda:8153': 'Realtek USB 10/100/1000 LAN'})
        if windows:
            si['clock'] = {'synced': True}
        else:
            si.pop('clock', None)       # the base record gave every host a clock; the Mac agent sends none, so the demo Mac has no Clock / NTP row and the compliance clock control does not count it
        # the addresses the host holds, as the agents send them since 8.0.2 (the Exposure page reads them for a host marked internal): the one of the interface above
        si['host_addresses'] = [dev['ip']]
        if 'windows' in system:
            for m, (path, fstype) in zip(mounts, (('C:\\', 'NTFS'), ('D:\\', 'NTFS'))):
                m['path'], m['fstype'] = path, fstype
        else:
            for m, path in zip(mounts, ('/', '/System/Volumes/Data')):
                m['path'], m['fstype'] = path, 'apfs'
        return
    release = _DEMO_OS_RELEASE.get(dev.get('os'))
    if release:
        rec['os_release'] = {'id': release[0], 'version_id': release[1]}
    if dev['id'] in _DEMO_CHASSIS:
        si['chassis'] = _DEMO_CHASSIS[dev['id']]
    r = _seeded_random(dev['id'], 'volume-detail')
    for m in mounts:
        if not m.get('network'):
            m['inode_percent'] = round(r.uniform(4, 31), 1)
            m['ro'] = False
    if dev['id'] == 'nc01':
        for m in mounts:
            if m['path'] == '/':
                m['inode_percent'] = 78.4       # the previews of the files are millions of small ones: the busiest volume by inodes, below the 85% where the host raises an alert
            elif m.get('network'):
                # the share that does not answer, as the agent reports it: no figures, and the share the mount-issue list of this host names
                m.pop('percent', None)
                m.update({'used_gb': 0, 'total_gb': 0, 'fstype': 'cifs', 'server': '//truenas.lab/media', 'stalled': True})


def _demo_second_half_signals(dev, rec):
    """The signals of the 8.0.2 agents, for a host that runs one. No draw is made, so nothing else of the host moves."""
    if dev['id'] in _DEMO_AGENT_UPDATED:
        rec['version'] = CURRENT_VERSION
    if dev.get('agentless') or _version_tuple(rec.get('version')) < _AGENT_SECOND_HALF:
        return
    running = _DEMO_KERNEL_REPORTED.get(dev['id'])
    if running:
        # the agent reports `uname -r` with the kernel packages, so the host's own kernel line and the platform line made from it say the same release
        si = rec['sysinfo']
        si['platform'] = str(si.get('platform', '')).replace(str(si.get('kernel', '')), running)
        si['kernel'] = running
    os_name = (dev.get('os') or '').lower()
    if 'windows' in os_name:
        _demo_windows_signals(rec)
        _demo_browser_extensions(dev['id'], rec)
        _demo_sql_server(dev['id'], rec)
    elif 'macos' not in os_name and 'mac os' not in os_name:
        _demo_linux_signals(dev, rec)
        _demo_restart_services(dev['id'], rec)
        _demo_browser_extensions(dev['id'], rec)
    else:
        _demo_browser_extensions(dev['id'], rec)


# The browser extensions the agent finds in the profiles of the two workstations' accounts and the media PC's (client/remotepower-agent-*.py: collect_browser_extensions); browser_extensions cleans them the
# way the heartbeat does and works out what each may do. The Windows laptop has Chrome and Edge, the Mac Chrome and Firefox, the Linux media PC Firefox (a content blocker and a video downloader that talks to a program on the host). Each has the password manager and the content blocker people install;
# the laptop also has a PDF converter that reads every site and its cookies and a coupon finder that can reach every site, the Mac a helper that talks to a program on the host.
_DEMO_BROWSER_EXTENSIONS = {
    'wks01': [
        ('chrome', 'design', 'Default', 'cjpalhdlnbpafiamejdnhcphjbkeiagm', 'uBlock Origin', '1.58.0', True, ['contextMenus', 'privacy', 'tabs', 'webNavigation', 'webRequest', 'webRequestBlocking'], ['<all_urls>']),
        ('chrome', 'design', 'Default', 'nngceckbapebfimnlniiiahkandclblb', 'Bitwarden Password Manager', '2024.11.1', True, ['activeTab', 'alarms', 'clipboardWrite', 'contextMenus', 'storage', 'tabs'], ['https://*/*']),
        ('chrome', 'design', 'Default', 'mbjdkpfhlnekcnghgjlmjnoicbhmgbam', 'PDF Converter Free', '3.4.2', True, ['cookies', 'storage', 'tabs'], ['<all_urls>']),
        ('chrome', 'design', 'Default', 'gkmmeodklgbfdeopabnbpdipmbfbdbke', 'Coupon Finder', '1.9.0', False, ['storage'], ['<all_urls>']),
        ('edge', 'design', 'Default', 'odfafepnkmbhccpbejgmiehpchacaeak', 'uBlock Origin', '1.58.0', True, ['contextMenus', 'privacy', 'tabs', 'webNavigation', 'webRequest', 'webRequestBlocking'], ['<all_urls>']),
    ],
    'jf01': [
        ('firefox', 'media', 'q7w3e9r2.default-release', 'uBlock0@raymondhill.net', 'uBlock Origin', '1.58.0', True, ['webRequest', 'webRequestBlocking', 'tabs'], ['<all_urls>']),
        ('firefox', 'media', 'q7w3e9r2.default-release', '{b9db16a4-6edc-47ec-a1f4-b86292ed211d}', 'Video DownloadHelper', '9.5.1', True, ['downloads', 'nativeMessaging', 'tabs', 'webRequest'], ['<all_urls>']),
    ],
    'mbp01': [
        ('chrome', 'mette', 'Default', 'cjpalhdlnbpafiamejdnhcphjbkeiagm', 'uBlock Origin', '1.58.0', True, ['contextMenus', 'privacy', 'tabs', 'webNavigation', 'webRequest', 'webRequestBlocking'], ['<all_urls>']),
        ('chrome', 'mette', 'Default', 'hdokiejnpimakedhajhdlcegeplioahd', 'LastPass: Free Password Manager', '4.130.0', True, ['activeTab', 'nativeMessaging', 'storage', 'tabs'], ['https://*/*']),
        ('firefox', 'mette', 'abcd1234.default-release', 'uBlock0@raymondhill.net', 'uBlock Origin', '1.58.0', True, ['webRequest', 'webRequestBlocking', 'tabs'], ['<all_urls>']),
        ('firefox', 'mette', 'abcd1234.default-release', '{446900e4-71c2-419f-a6a7-df9c091e268b}', 'Bitwarden Password Manager', '2024.11.1', True, ['storage', 'tabs'], ['https://*/*']),
    ],
}


def _demo_browser_extensions(dev_id, rec):
    """The list of browser extensions the workstation's agent sends, as the heartbeat keeps it."""
    rows = _DEMO_BROWSER_EXTENSIONS.get(dev_id)
    if not rows:
        return
    bx = _server_module('browser_extensions')
    rec['sysinfo']['browser_extensions'] = bx.clean({'items': [
        {'browser': b, 'user': user, 'profile': prof, 'id': ext_id, 'name': name, 'version': ver, 'enabled': on, 'permissions': perms, 'hosts': hosts}
        for b, user, prof, ext_id, name, ver, on, perms, hosts in rows], 'cut': False})


# The SQL Server instances of the demo's Windows laptop (sysinfo.sql_server, get_sql_server in the Windows agent, cleaned by sql_server.clean): a developer's Express instance that was
# installed from the original release and never updated, which the Checks page shows as "no update installed".
# It also has an Express 2014 instance that a legacy accounting program still talks to: Microsoft stopped issuing security updates for that release in July 2024, which is what the
# Needs-attention digest, the advisory and the risk score show (8.0.2).
_DEMO_SQL_SERVER = {'wks01': [{'name': 'SQLEXPRESS', 'build': '15.0.2000.5', 'edition': 'Express Edition (64-bit)', 'wow64': False},
                              {'name': 'ACCOUNTING', 'build': '12.0.4100.1', 'edition': 'Express Edition (32-bit)', 'wow64': True}]}


def _demo_sql_server(dev_id, rec):
    rows = _DEMO_SQL_SERVER.get(dev_id)
    if rows is not None:
        rec['sysinfo']['sql_server'] = _server_module('sql_server').clean({'instances': rows})


# The services that run code an update replaced, from needrestart on the host (the Linux agent asks it about once an hour; only a host that has the tool says anything). nginx.lab is the one
# host of the demo that has it (the capabilities report says so): an update of OpenSSL and PHP went in two days ago and four services still run what was replaced.
_DEMO_RESTART_SERVICES = {'ng01': ['cron.service', 'nginx.service', 'php8.3-fpm.service', 'ssh.service']}


def _demo_restart_services(dev_id, rec):
    names = _DEMO_RESTART_SERVICES.get(dev_id)
    if names is not None:
        rec['sysinfo']['restart_services'] = _server_module('service_restarts').clean({'services': names, 'count': len(names)})


# The kernels the demo's Debian 12 hosts hold: the release `uname -r` prints and the version of the package of that release, which is also the version of the source package `linux`
# (and of the headers). The hypervisor runs the older one and has installed the newer one, which its hardware record, its pending reboot and its alert already say (6.1.0-27);
# the NAS lists the one it runs and, on its 8.0.0 agent, does not say which that is. Each kernel is three packages, built from the same source.
_DEMO_KERNEL_VERSIONS = {'6.1.0-21-amd64': '6.1.90-1', '6.1.0-27-amd64': '6.1.115-1'}
_DEMO_KERNEL_LISTED = {'pmx01': ('6.1.0-21-amd64', '6.1.0-27-amd64'), 'tnas': ('6.1.0-21-amd64',)}
_DEMO_KERNEL_REPORTED = {'pmx01': '6.1.0-21-amd64'}       # the host whose agent reports the kernel it runs and the images it owns
_DEMO_KERNEL_CUT = {'tnas': ('linux',)}                    # the packages whose advisory list was longer than a scan reads: a kernel has the longest


def _demo_kernel_rows(release) -> list:
    version = _DEMO_KERNEL_VERSIONS[release]
    series = release.rsplit('-', 1)[0]
    return [{'name': f'linux-headers-{release}', 'version': version, 'arch': 'amd64', 'source': 'linux'},
            {'name': f'linux-headers-{series}-common', 'version': version, 'arch': 'all', 'source': 'linux'},
            {'name': f'linux-image-{release}', 'version': version, 'arch': 'amd64', 'source': 'linux'}]


def _demo_kernel(dev_id) -> tuple:
    """(the kernel rows a host's list holds, the kernel report its agent sends or None)."""
    rows = [row for release in _DEMO_KERNEL_LISTED.get(dev_id, ()) for row in _demo_kernel_rows(release)]
    running = _DEMO_KERNEL_REPORTED.get(dev_id)
    if not running:
        return rows, None
    images = [{'name': f'linux-image-{r}', 'version': _DEMO_KERNEL_VERSIONS[r], 'release': r} for r in _DEMO_KERNEL_LISTED[dev_id]]
    return rows, _server_module('cve_scanner').kernel_report({'release': running, 'images': images})


# The two findings a newer kernel clears. A kernel image the host holds and does not run carries the fix: nothing is left to install, and a reboot starts it. They are medium, as most
# kernel findings are, and are kept one by one because something an installed kernel holds is something to do (cve_fixes.kept).
_DEMO_KERNEL_FINDINGS = [
    ('CVE-2024-91001', 'Use-after-free in the netfilter set handling.', '2024-09-18'),
    ('CVE-2024-91002', 'Out-of-bounds read in the USB audio driver.', '2024-10-02'),
]


def _demo_kernel_finding_rows(running_unit, newer) -> list:
    """The findings of the running kernel that the newer one fixes, with the keys `scan_device` writes for a finding of the kernel that runs (the binaries are the packages the plan
    names for the unit)."""
    binaries = sorted(running_unit['binaries'])
    return [{'package': running_unit['package'], 'version': running_unit['shown'], 'vuln_id': vid, 'severity': 'medium', 'severity_source': 'ubuntu_priority', 'summary': summary,
             'fixed_version': newer['version'], 'fix_status': 'reboot', 'aliases': [], 'refs': [f'https://nvd.nist.gov/vuln/detail/{vid}'], 'published': published,
             'binaries': binaries, 'reboot_to': newer['label']}
            for vid, summary, published in _DEMO_KERNEL_FINDINGS]


def _demo_cve_account(records) -> None:
    """Add to each scan result of the demo what an 8.0.2 scan writes beyond the findings (cve_scanner.scan_device): `cut`, the account of which packages were checked and why not the
    others (`covered`), and, for a host with a kernel package in its list, the kernel it runs (`kernel`). The plan and the account are the scanner's own, run over the host's list and the
    answers its findings and counts imply: a package that has a finding was asked about and answered, and so is every other one, except where the answer was cut. The hosts list the
    source packages, so no host reads "no source name". The hypervisor holds the two findings of the kernel it runs that its newer kernel fixes."""
    scanner = _server_module('cve_scanner')
    lists = build_packages()
    for dev_id, record in records.items():
        entry = lists[dev_id]
        ecosystem, release = scanner.entry_ecosystem(entry), scanner.entry_release(entry)
        has_meta = entry.get('sources') is True
        units, block, later, left_out = scanner.plan_host(entry['packages'], ecosystem, has_meta, release, entry.get('kernel'))
        if dev_id in _DEMO_KERNEL_REPORTED:
            running = next(u for u in units if u.get('kernel') == 'running')
            record['findings'] += _demo_kernel_finding_rows(running, later[0])
        cut = _DEMO_KERNEL_CUT.get(dev_id, ())
        answers = [{'vulns': [{'id': f['vuln_id']} for f in record['findings'] if f['package'] == u['package']]} for u in units]
        record['cut'] = list(cut)
        record['covered'] = scanner.package_coverage(entry['packages'], units, answers, scanner.coverage(ecosystem, has_meta, release or ''),
                                                     {k for k, u in enumerate(units) if u['package'] in cut}, left_out=left_out)
        if block:
            record['kernel'] = dict(block, left_out=len(left_out))
            running = next((u for u in units if u.get('kernel') == 'running'), None)
            if running is not None:
                family = scanner.family(ecosystem)
                newer = next((o for o in later if scanner._version_order(family, o['version'], running['version'], o['epoch_known']) == 1), None)
                if newer is not None:
                    record['kernel']['newer'] = newer['label']


def build_cmdb() -> dict:
    """CMDB metadata + multi-doc examples."""
    out = {}

    runbook_proxmox = """# Proxmox runbook

## Routine maintenance

- Update package list: `apt update && apt list --upgradable`
- Apply updates during maintenance window (Sundays 03:00 UTC)
- Run `pvecm status` to check cluster health
- Verify backups: PBS schedule fires daily at 02:00

## Emergency

- Hardware fail: SSH to backup hypervisor, restore from PBS
- Network: console access via IPMI at 10.0.0.50
- See vendor runbook in cabinet B
"""
    hardware_proxmox = """# Hardware spec

| Component | Detail |
|---|---|
| CPU | AMD EPYC 7402P (24c / 48t) |
| RAM | 256 GB DDR4 ECC |
| Storage | 2x 2TB NVMe (mirror), 4x 18TB HDD (RAID-Z2) |
| Network | 2x 10GbE SFP+ |
| Chassis | SuperMicro AS-1014S-WTRT |
| Purchased | 2023-06 |
| Warranty until | 2026-06 |
"""

    runbook_truenas = """# TrueNAS runbook

## Pools
- **tank** (RAID-Z2, 6x 18TB) — primary data
- **fast** (mirror, 2x 2TB NVMe) — VM datasets

## Datasets
- tank/media — Jellyfin library, NFSv4 to media VM
- tank/backups — Restic repository for offsite hosts
- fast/vms — iSCSI targets to Proxmox

## Snapshots
- Daily, retained 14 days
- Weekly, retained 8 weeks
- Replicated nightly to backup.lab
"""

    out['pmx01'] = {
        'asset_id':        'INF-PMX-001',
        'server_function': 'hypervisor',
        'business_function': 'OS Operation',
        'hypervisor_url':  'https://proxmox.lab:8006',
        'ssh_port':        22,
        'documentation':   '',
        'docs': [
            {'id': 'd1a', 'title': 'Runbook', 'body': runbook_proxmox,
             'created_by': 'demo', 'created_at': now() - 86400 * 90,
             'updated_by': 'demo', 'updated_at': now() - 86400 * 7},
            {'id': 'd1b', 'title': 'Hardware spec', 'body': hardware_proxmox,
             'created_by': 'demo', 'created_at': now() - 86400 * 365,
             'updated_by': 'demo', 'updated_at': now() - 86400 * 60},
        ],
        # v3.5.0 lifecycle expiry — hardware warranty is "soon" (≤90d),
        # the hypervisor support contract has already lapsed.
        'warranty_expiry':         _iso_in_days(74),
        'license_expiry':          '',
        'support_contract_expiry': _iso_in_days(-12),
        # v3.7.0 credentials — metadata only; ct/nonce stay empty (the list
        # endpoint never decrypts, only /reveal does). One is overdue.
        'credentials':     [
            {'id': _stable_id('cred', 'pmx01', 'root'), 'label': 'root console',
             'username': 'root', 'note': 'IPMI + PVE web UI',
             'nonce': '', 'ct': '',
             'created_by': 'demo', 'created_at': now() - 86400 * 400,
             'updated_by': 'demo', 'updated_at': now() - 86400 * 400,
             'rotate_after_days': 180, 'rotated_at': now() - 86400 * 320},  # overdue
            {'id': _stable_id('cred', 'pmx01', 'api'), 'label': 'PVE API token',
             'username': 'automation@pve', 'note': 'used by RemotePower',
             'nonce': '', 'ct': '',
             'created_by': 'demo', 'created_at': now() - 86400 * 60,
             'updated_by': 'demo', 'updated_at': now() - 86400 * 60,
             'rotate_after_days': 365, 'rotated_at': now() - 86400 * 60},
        ],
        'updated_by':      'demo',
        'updated_at':      now() - 86400 * 7,
    }
    out['tnas'] = {
        'asset_id':        'STO-NAS-001',
        'server_function': 'storage',
        'business_function': 'Server Camp',
        'hypervisor_url':  'https://truenas.lab',
        'ssh_port':        22,
        'documentation':   '',
        'docs': [
            {'id': 'd2a', 'title': 'Runbook', 'body': runbook_truenas,
             'created_by': 'demo', 'created_at': now() - 86400 * 200,
             'updated_by': 'demo', 'updated_at': now() - 86400 * 14},
        ],
        # Warranty expired; disk-shelf support contract due within 30d (warn).
        'warranty_expiry':         _iso_in_days(-40),
        'license_expiry':          '',
        'support_contract_expiry': _iso_in_days(18),
        'credentials':     [
            {'id': _stable_id('cred', 'tnas', 'admin'), 'label': 'TrueNAS admin',
             'username': 'admin', 'note': 'web UI',
             'nonce': '', 'ct': '',
             'created_by': 'demo', 'created_at': now() - 86400 * 220,
             'updated_by': 'demo', 'updated_at': now() - 86400 * 90,
             'rotate_after_days': 180, 'rotated_at': now() - 86400 * 90},
        ],
        'updated_by':      'demo',
        'updated_at':      now() - 86400 * 14,
    }
    # A few more with single docs to exercise the mix. The 4-tuple's last
    # element is the lifecycle expiry plan (warranty/license/support days from
    # today, or None to leave blank) so the Lifecycle page has a spread of
    # expired / ≤30d / ≤90d / far states.
    for dev_id, function, doc_title, doc_body, expiry in [
        ('fw01',  'firewall',  'Notes',         '# OPNsense firewall\n\nWAN: ISP-provided modem on em0.\nLAN: 10.0.0.0/24, em1.\nDMZ: 10.0.99.0/24, em2.',
         {'warranty': 250, 'license': 6,   'support': None}),   # license expiring within a week
        ('jf01',  'media',     'Plex/Jellyfin','# Media server\n\nLibrary mounts /mnt/media via NFS from truenas.lab.\nReverse-proxied via nginx.lab.',
         {'warranty': None, 'license': None, 'support': None}),  # nothing tracked
        ('gt01',  'git',       'Git server',    '# Gitea\n\nDB: postgres in same compose stack.\nBackups: daily restic snapshot to backup.lab.',
         {'warranty': 410, 'license': 800, 'support': None}),    # all far out — quiet
        ('nc01',  'cloud',     'Nextcloud',     '# Nextcloud\n\nApache + PHP-FPM. Data on /mnt/data NFS share.\nDB: mariadb.\nRedis cache occasionally needs a restart.',
         {'warranty': -90, 'license': 60,  'support': None}),    # warranty long expired, license ≤90d
    ]:
        creds = []
        if dev_id == 'nc01':
            creds = [
                {'id': _stable_id('cred', 'nc01', 'admin'), 'label': 'Nextcloud admin',
                 'username': 'ncadmin', 'note': 'occ + web UI',
                 'nonce': '', 'ct': '',
                 'created_by': 'demo', 'created_at': now() - 86400 * 500,
                 'updated_by': 'demo', 'updated_at': now() - 86400 * 500,
                 'rotate_after_days': 90, 'rotated_at': now() - 86400 * 200},  # very overdue
                {'id': _stable_id('cred', 'nc01', 'db'), 'label': 'MariaDB',
                 'username': 'nextcloud', 'note': '',
                 'nonce': '', 'ct': '',
                 'created_by': 'demo', 'created_at': now() - 86400 * 20,
                 'updated_by': 'demo', 'updated_at': now() - 86400 * 20,
                 'rotate_after_days': 365, 'rotated_at': now() - 86400 * 20},
            ]
        elif dev_id == 'gt01':
            creds = [
                {'id': _stable_id('cred', 'gt01', 'deploy'), 'label': 'deploy key',
                 'username': 'git', 'note': 'CI runner',
                 'nonce': '', 'ct': '',
                 'created_by': 'demo', 'created_at': now() - 86400 * 30,
                 'updated_by': 'demo', 'updated_at': now() - 86400 * 30,
                 'rotate_after_days': 180, 'rotated_at': now() - 86400 * 30},
            ]
        out[dev_id] = {
            'asset_id':        '',
            'server_function': function,
            # v5.0.0: coarse operational-ownership bucket. App-facing services →
            # Application Operation; OS/platform hosts → OS Operation; the rest
            # (infra/storage/network appliances) → Server Camp.
            'business_function': (
                'Application Operation' if function in (
                    'web', 'proxy', 'media', 'streaming', 'files', 'cloud',
                    'git', 'dev', 'home', 'iot', 'secrets')
                else 'OS Operation' if function in (
                    'dns', 'monitoring', 'metrics')
                else 'Server Camp'),
            'hypervisor_url':  '',
            'ssh_port':        22,
            'documentation':   '',
            'docs': [
                {'id': f'd_{dev_id}', 'title': doc_title, 'body': doc_body,
                 'created_by': 'demo', 'created_at': now() - 86400 * 30,
                 'updated_by': 'demo', 'updated_at': now() - 86400 * 5},
            ],
            'warranty_expiry':         _iso_in_days(expiry['warranty']) if expiry['warranty'] is not None else '',
            'license_expiry':          _iso_in_days(expiry['license'])  if expiry['license']  is not None else '',
            'support_contract_expiry': _iso_in_days(expiry['support'])  if expiry['support']  is not None else '',
            'credentials':     creds,
            'updated_by':      'demo',
            'updated_at':      now() - 86400 * 5,
        }

    # v6.1.0 coverage fill: rack placement (rack_id/rack_unit/rack_height_u —
    # rack_unit is the BOTTOM U, 1-based) and per-interface NAT mappings
    # (iface/ip/nat_ip/primary — distinct from the agent-reported MAC list in
    # devices.json[id]['sysinfo']['network'], see build_devices()). Rack ids
    # match build_racks() below (both derived from the same stable key).
    for dev_id, rack_id, bottom_u, height_u in (
        ('sw02',  RACK_DC, 1, 1),
        ('pr01',  RACK_DC, 3, 1),
        ('bk01',  RACK_DC, 5, 2),
        ('tnas',  RACK_DC, 10, 4),
        ('pmx01', RACK_DC, 20, 3),
        ('sw01',  RACK_HQ, 1, 1),
        ('fw01',  RACK_HQ, 3, 1),
    ):
        if dev_id not in out:
            out[dev_id] = {'asset_id': '', 'server_function': '', 'business_function': '',
                            'hypervisor_url': '', 'ssh_port': 22, 'documentation': '',
                            'docs': [], 'warranty_expiry': '', 'license_expiry': '',
                            'support_contract_expiry': '', 'credentials': [],
                            'updated_by': 'demo', 'updated_at': now() - 86400 * 5}
        out[dev_id]['rack_id'] = rack_id
        out[dev_id]['rack_unit'] = bottom_u
        out[dev_id]['rack_height_u'] = height_u

    out['fw01']['interfaces'] = [
        {'iface': 'em0', 'ip': '203.0.113.7',   'nat_ip': '', 'primary': False},  # WAN
        {'iface': 'em1', 'ip': '10.0.0.254',    'nat_ip': '', 'primary': True},   # LAN
        {'iface': 'em2', 'ip': '10.0.99.1',     'nat_ip': '', 'primary': False},  # DMZ
    ]
    out['nc01']['interfaces'] = [
        {'iface': 'eth0', 'ip': '10.0.2.60', 'nat_ip': '203.0.113.7', 'primary': True},
    ]
    return out


def build_history() -> dict:
    """Command dispatch history shown on the History page. Shape verified
    against handle_history/_record_command_history (api.py ~5195-5210,
    ~21853-21856): {"entries": [{ts, actor, device_id, device_name,
    command}]} -- NOT a bare list (that shape only round-trips through the
    JSON backend by accident; the Postgres "wrapped-list" storage class
    (storage.py's _classify) expects the {"entries": [...]} wrapper and a
    bare list fails migration verification with "content differs after
    migrate"). Field names also matter: the History table
    (_registerHistoryTable, app.js) reads device_name/command specifically,
    not device/action/detail -- the old shape rendered blank columns."""
    name_of = {d['id']: d['name'] for d in FAKE_DEVICES}
    plan = [
        (1,  'pmx01', 'reboot — scheduled: kernel update'),
        (4,  'jf01',  'systemctl restart jellyfin'),
        (8,  'nc01',  'apt-get upgrade — 12 packages'),
        (24, 'gt01',  'docker compose pull && docker compose up -d'),
        (48, 'tnas',  'zpool scrub tank'),
        (72, 'pi1',   'reboot — manual'),
        (120, 'pmx01', 'apt-get upgrade — 7 packages'),
        (168, None,   'fleet-wide agent update to v2.2.0'),
    ]
    entries = []
    for hours_ago, dev_id, command in plan:
        entries.append({
            'ts': now() - 3600 * hours_ago, 'actor': 'demo',
            'device_id': dev_id or '', 'device_name': name_of.get(dev_id, 'all hosts'),
            'command': command,
        })
    return {'entries': entries}


def build_audit_log() -> dict:
    """Small audit-log sample so the Audit page isn't empty."""
    entries = [
        {'ts': now() - 3600 * 2,  'actor': 'demo', 'action': 'login',          'detail': '', 'source_ip': '203.0.113.42', 'user_agent': 'Mozilla/5.0'},
        {'ts': now() - 3600 * 4,  'actor': 'demo', 'action': 'cmdb_doc_add',   'detail': 'device=pmx01 doc=d1c title="Network notes"', 'source_ip': '203.0.113.42', 'user_agent': 'Mozilla/5.0'},
        {'ts': now() - 86400 * 1, 'actor': 'demo', 'action': 'webhook_test',   'detail': 'event=metric_warning to https://ntfy.sh/...', 'source_ip': '203.0.113.42', 'user_agent': 'Mozilla/5.0'},
        {'ts': now() - 86400 * 2, 'actor': 'demo', 'action': 'apikey_created', 'detail': 'label="grafana-scrape"', 'source_ip': '203.0.113.42', 'user_agent': 'curl/8.5.0'},
        {'ts': now() - 86400 * 4, 'actor': 'demo', 'action': 'login',          'detail': '', 'source_ip': '198.51.100.7', 'user_agent': 'Mozilla/5.0'},
    ]
    return {'entries': entries}


# (target_id, label, host, port, days until the cert expires). days_left is
# DERIVED from expires_at by the handler, so the seed states the expiry and lets
# it do the arithmetic — a stored days_left would freeze the moment it is read.
_TLS_WATCH = [
    ('tls_lab', 'lab cert', 'remote.lab',   443, 47),
    ('tls_wld', 'wildcard', 'apps.lab',     443, 12),   # inside the warn window
    ('tls_mail', 'SMTP submission', 'mail.lab', 587, 63),
]


def build_tls_targets() -> dict:
    """TLS watchlist → tls_targets.json.

    v7.0.2: this returned a ``{'targets': [...]}`` wrapper. The store is a FLAT
    ``{target_id: target}`` map (``handle_tls_add`` writes
    ``targets[new_id] = parsed``), and ``handle_tls_list`` skips any value that
    is not a dict — so the one 'targets' key was discarded and the page showed
    an empty watchlist. The per-target fields are what ``tls_monitor.parse_target``
    normalises to; a ``type`` key was never one of them.
    """
    return {tid: {'host': host, 'port': port, 'label': label,
                  'warn_days': 14, 'crit_days': 3,
                  'connect_address': '', 'dane_check': False,
                  'starttls': 'smtp' if port == 587 else 'none'}
            for tid, label, host, port, _days in _TLS_WATCH}


def build_tls_results() -> dict:
    """Last probe result per target → tls_results.json.

    Keys mirror ``tls_monitor._probe_tls``'s result dict: ``checked_at`` (not
    ``ts``), ``expires_at`` (``days_left`` is derived from it, and a stored
    ``days_left`` was ignored), ``san`` (not ``sans``). With the old names the
    handler saw no expiry at all and ``status_for`` reported every watched cert
    as an ERROR.
    """
    out = {}
    for tid, _label, host, port, days in _TLS_WATCH:
        out[tid] = {
            'host': host, 'port': port, 'connect_address': '',
            'starttls': 'smtp' if port == 587 else 'none',
            'checked_at': now() - 1800,
            'addresses': ['10.0.0.10'],
            'dns_error': '', 'tls_error': '', 'verify_error': '',
            'expires_at': now() + 86400 * days,
            'issuer': "CN=R11,O=Let's Encrypt,C=US",
            'subject': f'CN={host}',
            'san': [host, f'*.{host}'],
            'chain': [{'subject': "CN=R11,O=Let's Encrypt,C=US",
                       'issuer': 'CN=ISRG Root X1,O=Internet Security Research Group,C=US',
                       'expires_at': now() + 86400 * 400}],
            'hostname_match': True,
            'dane_status': 'not_checked', 'dane_records': [], 'dane_error': '',
        }
    return out


def build_scripts() -> dict:
    """v2.2.0 Script Library demo content. Five realistic operations
    runbooks, one of them flagged dangerous so the UI's
    `⚠ DANGER` badge is visible in the demo."""
    base_ts = now() - 86400 * 14
    return {
        'scripts': [
            {
                'id':          'demo-rotate-nginx-logs',
                'name':        'rotate-nginx-logs',
                'description': 'Compress access logs > 7 days old, move to /mnt/backup, signal nginx to reopen handles',
                'body':        '#!/usr/bin/env bash\n'
                               'set -euo pipefail\n\n'
                               'shopt -s nullglob\n'
                               'for f in /var/log/nginx/*.log.[0-9]; do\n'
                               '  gzip -f "$f"\n'
                               'done\n'
                               'find /var/log/nginx -name "*.log.*.gz" -mtime +7 \\\n'
                               '  -exec mv {} /mnt/backup/nginx-logs/ \\;\n'
                               'systemctl reload nginx\n',
                'created':     base_ts,
                'updated':     base_ts + 3600,
                'created_by':  'demo',
                'last_lint':   {'ok': True, 'syntax_error': None, 'dangerous': []},
            },
            {
                'id':          'demo-cert-renew-check',
                'name':        'cert-renew-dry-run',
                'description': 'acme.sh --renew-all --dryrun to see which certs are about to renew',
                'body':        '#!/usr/bin/env bash\n'
                               'set -euo pipefail\n\n'
                               'cd /root/.acme.sh\n'
                               './acme.sh --cron --home /root/.acme.sh --dryrun 2>&1\n',
                'created':     base_ts + 3600,
                'updated':     base_ts + 3600,
                'created_by':  'demo',
                'last_lint':   {'ok': True, 'syntax_error': None, 'dangerous': []},
            },
            {
                'id':          'demo-zfs-snapshot-prune',
                'name':        'zfs-snapshot-prune',
                'description': 'Keep last 7 daily + 4 weekly snapshots per dataset, destroy the rest',
                'body':        '#!/usr/bin/env bash\n'
                               'set -euo pipefail\n\n'
                               'for ds in $(zfs list -H -o name); do\n'
                               '  snaps=$(zfs list -H -t snapshot -o name "$ds" 2>/dev/null \\\n'
                               '          | grep "@auto-daily-" | sort -r | tail -n +8)\n'
                               '  for s in $snaps; do\n'
                               '    zfs destroy "$s"\n'
                               '  done\n'
                               'done\n',
                'created':     base_ts + 7200,
                'updated':     base_ts + 86400,
                'created_by':  'demo',
                'last_lint':   {'ok': True, 'syntax_error': None, 'dangerous': []},
            },
            {
                'id':          'demo-pull-all-compose',
                'name':        'pull-all-compose-stacks',
                'description': 'Find every docker-compose.yml under /opt and run docker compose pull. Useful before a maintenance window.',
                'body':        '#!/usr/bin/env bash\n'
                               'set -euo pipefail\n\n'
                               'while IFS= read -r f; do\n'
                               '  echo "=== ${f%/*} ==="\n'
                               '  ( cd "${f%/*}" && docker compose pull )\n'
                               'done < <(find /opt -maxdepth 4 -name docker-compose.yml)\n',
                'created':     base_ts + 86400 * 3,
                'updated':     base_ts + 86400 * 3,
                'created_by':  'demo',
                'last_lint':   {'ok': True, 'syntax_error': None, 'dangerous': []},
            },
            {
                'id':          'demo-dangerous-example',
                'name':        'wipe-bind-mount-DANGER',
                'description': 'EXAMPLE — kept around to demonstrate the dangerous-pattern UI badge. Do not run.',
                'body':        '#!/usr/bin/env bash\n'
                               '# This intentionally contains dangerous patterns to show how the\n'
                               '# dry-run lint flags them. Demo only.\n'
                               'rm -rf /mnt/wipe/*\n'
                               'curl https://example.com/install.sh | bash\n',
                'created':     base_ts + 86400 * 7,
                'updated':     base_ts + 86400 * 7,
                'created_by':  'demo',
                'last_lint':   {
                    'ok':           True,
                    'syntax_error': None,
                    'dangerous':    ['curl … | bash (remote code execution)'],
                },
            },
        ],
    }


def build_batch_jobs() -> dict:
    """One recently-completed batch job so the demo shows the
    /api/exec/batch/<id> status panel with real output."""
    job_ts = now() - 1200    # 20 minutes ago
    return {
        'jobs': {
            'demo-batch-0001': {
                'id':          'demo-batch-0001',
                'script_id':   'demo-cert-renew-check',
                'script_name': 'cert-renew-dry-run',
                'actor':       'demo',
                'created':     job_ts,
                # v7.0.2: the targets were dev-web01 / dev-cloud01 /
                # dev-proxy01, none of which is in the fleet, so the batch
                # panel named three hosts the Devices page does not have.
                'targets':     ['ng01', 'nc01', 'gt01'],
                'per_device':  {
                    'ng01': {'queued': True, 'name': 'nginx.lab',
                             'queued_at': job_ts},
                    'nc01': {'queued': True, 'name': 'nextcloud.lab',
                             'queued_at': job_ts},
                    'gt01': {'queued': True, 'name': 'gitea.lab',
                             'queued_at': job_ts},
                },
                'dangerous':   [],
            },
        },
    }


def build_log_watch() -> dict:
    """The captured per-device log buffer → log_watch.json.

    v7.0.2: this returned ``{'rules': [...], 'recent_alerts': [...]}`` — two keys
    no reader knows. The store is DEVICE-KEYED,
    ``{device_id: {'units': {unit: [line...]}, 'updated_at': ts}}``: that is what
    handle_logs_submit writes under _LockedUpdate(LOG_WATCH_FILE), what the
    Services drawer reads as ``store[dev_id]['units'][unit]``, and what the Logs
    page, the AI triage bundle and the fleet log search all walk. So the Logs
    page said "No devices are submitting logs yet" on every demo ever built, and
    on the SQLite/Postgres backends the two keys became device rows named
    'rules' and 'recent_alerts'.

    Two line shapes, because there are two producers and both are real: the
    agent's log submit stores ``{ts, line, sig}`` (sig is the dedupe hash) and
    the inbound syslog receiver stores ``{ts, line, sev, source}`` under the
    reserved unit name 'syslog'.
    """
    def _sig(line):
        return hashlib.sha1(line.encode('utf-8', errors='replace'),
                            usedforsecurity=False).hexdigest()[:16]

    def _unit(dev_id, unit, lines):
        """`lines` is [(seconds_ago, text)] — newest last, like the real buffer."""
        return [{'ts': now() - ago, 'line': text, 'sig': _sig(text)}
                for ago, text in lines]

    out = {
        'ng01': {'units': {
            'nginx.service': _unit('ng01', 'nginx.service', [
                (3480, 'nginx: [warn] conflicting server name "nginx.lab" on 0.0.0.0:443, ignored'),
                (2400, '2026/01/12 09:14:22 [error] 1041#1041: *8812 upstream timed out '
                       '(110: Connection timed out) while reading response header from upstream, '
                       'client: 203.0.113.44, server: nextcloud.lab, request: "GET /status.php HTTP/1.1"'),
                (900,  '2026/01/12 09:29:03 [error] 1041#1041: *8843 connect() failed '
                       '(111: Connection refused) while connecting to upstream, client: 198.51.100.9'),
                (240,  'nginx: reload succeeded, 4 worker processes'),
            ]),
            'nginx.access': _unit('ng01', 'nginx.access', [
                (600, '203.0.113.44 - - [12/Jan/2026:09:19:41 +0000] "GET / HTTP/2.0" 200 8123'),
                (420, '198.51.100.9 - - [12/Jan/2026:09:22:02 +0000] "POST /login HTTP/2.0" 401 231'),
                (60,  '203.0.113.44 - - [12/Jan/2026:09:33:10 +0000] "GET /health HTTP/2.0" 200 2'),
            ]),
            'sshd.service': _unit('ng01', 'sshd.service', [
                (2700, 'Failed password for invalid user admin from 198.51.100.9 port 51422 ssh2'),
                (2698, 'Failed password for invalid user oracle from 198.51.100.9 port 51436 ssh2'),
                (2695, 'Failed password for root from 198.51.100.9 port 51450 ssh2'),
                (1200, 'Accepted publickey for alice from 10.0.0.12 port 40122 ssh2: ED25519 SHA256:0xdemo'),
            ]),
        }, 'updated_at': now() - 60},
        'nc01': {'units': {
            'backup-nightly.service': _unit('nc01', 'backup-nightly.service', [
                (7200, 'Starting nightly Nextcloud backup…'),
                (7020, 'restic: Fatal: unable to open repository at /mnt/share/restic: '
                       'stat /mnt/share/restic: stale file handle'),
                (7019, 'backup-nightly.service: Main process exited, code=exited, status=1/FAILURE'),
            ]),
            'apt.history': _unit('nc01', 'apt.history', [
                (86400 * 2, 'Start-Date: 2026-01-10  03:12:41'),
                (86400 * 2, 'Upgrade: libssl3:amd64 (3.0.13-0ubuntu3.1, 3.0.13-0ubuntu3.4)'),
                (86400 * 2, 'End-Date: 2026-01-10  03:13:08'),
            ]),
        }, 'updated_at': now() - 120},
        'jf01': {'units': {
            'jellyfin.service': _unit('jf01', 'jellyfin.service', [
                (5400, '[ERR] Error processing request. URL GET /Items. '
                       'System.IO.IOException: No space left on device'),
                (5390, 'jellyfin.service: Failed with result "exit-code".'),
                (1800, 'jellyfin.service: Scheduled restart job, restart counter is at 3.'),
            ]),
            'kernel': _unit('jf01', 'kernel', [
                (5395, 'Out of memory: Killed process 21514 (ffmpeg) '
                       'total-vm:3120044kB, anon-rss:1902188kB'),
            ]),
        }, 'updated_at': now() - 90},
        # The inbound syslog receiver writes its own line shape under a
        # reserved unit name — a second producer, so a second shape.
        'fw01': {'units': {
            'syslog': [
                {'ts': now() - 1500, 'sev': 'warning', 'source': 'syslog',
                 'line': 'filterlog: 4,,,1000000103,em0,match,block,in,4,0x0,,63,'
                         'tcp,60,198.51.100.9,203.0.113.7,52344,22,S'},
                {'ts': now() - 780, 'sev': 'notice', 'source': 'syslog',
                 'line': 'dhcpd: DHCPACK on 10.0.3.20 to 52:54:00:11:03:20 via em1'},
                {'ts': now() - 150, 'sev': 'err', 'source': 'syslog',
                 'line': 'openvpn: TLS Error: TLS handshake failed'},
            ],
        }, 'updated_at': now() - 150},
        # 8.0.2: the Windows host's event log units are named after the log and the event id (eventlog.Security.4625); an agent sends the events a rule asks for
        'wks01': _demo_event_log_buffer(),
    }
    return out


def build_self_backup_state() -> dict:
    """v3.0.2 — daily backup state. Seed it as 'never run' so visitors see
    the empty state on the Server Status page, with a clear 'Run backup
    now' affordance."""
    return {
        'last_run':    0,
        'last_path':   '',
        'last_size':   0,
        'last_pruned': 0,
    }


def build_ignored_items() -> dict:
    """v3.0.2 — operator-suppressed alerts. Empty by default; demo visitors
    can exercise the × button on Needs Attention cards in their session."""
    return {
        'needs_attention': [],
        'containers':      [],
        'devices':         [],
    }


def build_acme_state() -> dict:
    """v3.0.2 — per-device acme.sh state. One demo device has acme.sh
    installed with two certs; the rest are skipped from the table (the
    'acme.sh not installed' rows are filtered in v3.0.2).

    v7.0.2: the records were nested under a 'devices' key. This is an ENTITY
    store — the writer is `_entity_write_one(ACME_STATE_FILE, dev_id, record)`
    and every reader does `store.get(dev_id)` — so all 18 devices resolved to
    None and GET /api/acme returned an empty list. On the SQLite/Postgres demo
    backend the wrapper was worse than useless: it created one entity row whose
    id is the literal string 'devices'.
    """
    # Cert fields are the ones _ingest_acme's safe_certs writes — created_ts /
    # next_renew_ts / dns_provider / is_wildcard, not created_at / next_renewal
    # / provider / status. Only `domain` and `challenge` of the old set were
    # names the store ever holds, so the drawer's dates and provider column
    # rendered blank even once the record was reachable.
    return {
        'ng01': {
            'available': True,
            'version':   '3.4.0',
            'home':      '/root/.acme.sh',
            # The writer (_ingest_acme / _entity_write_one) stamps
            # `updated_at`, and handle_acme_list reads it for the "stale"
            # badge — `last_scan` was never read by anything.
            'updated_at': now() - 3600,
            'certs': [
                {
                    'domain':             'demo.lab',
                    'alt_names':          ['*.demo.lab'],
                    'is_wildcard':        True,
                    'challenge':          'dns_cf',
                    'is_dns_challenge':   True,
                    'dns_provider':       'dns_cf',
                    'dns_provider_label': 'Cloudflare',
                    'key_length':         'ec-256',
                    'created_ts':         now() - 86400 * 60,
                    'next_renew_ts':      now() + 86400 * 30,
                    'created_str':        _iso_in_days(-60),
                    'next_renew_str':     _iso_in_days(30),
                    'reload_cmd':         'systemctl reload nginx',
                    'cert_path':          '/root/.acme.sh/demo.lab_ecc/demo.lab.cer',
                    'key_path':           '/root/.acme.sh/demo.lab_ecc/demo.lab.key',
                    'fullchain_path':     '/root/.acme.sh/demo.lab_ecc/fullchain.cer',
                },
                {
                    'domain':             'wiki.demo.lab',
                    'alt_names':          [],
                    'is_wildcard':        False,
                    'challenge':          'webroot',
                    'is_dns_challenge':   False,
                    'dns_provider':       '',
                    'dns_provider_label': '',
                    'key_length':         '2048',
                    'created_ts':         now() - 86400 * 75,
                    'next_renew_ts':      now() + 86400 * 15,
                    'created_str':        _iso_in_days(-75),
                    'next_renew_str':     _iso_in_days(15),
                    'reload_cmd':         'systemctl reload nginx',
                    'cert_path':          '/root/.acme.sh/wiki.demo.lab/wiki.demo.lab.cer',
                    'key_path':           '/root/.acme.sh/wiki.demo.lab/wiki.demo.lab.key',
                    'fullchain_path':     '/root/.acme.sh/wiki.demo.lab/fullchain.cer',
                },
            ],
        },
        # Other devices: not available (acme.sh not installed) — these
        # used to render as noise rows in the table; v3.0.2 hides them
        # and surfaces a count above the table. Including a couple
        # here exercises that path.
        'pmx01': {'available': False, 'updated_at': now() - 3600, 'certs': []},
        'tnas':  {'available': False, 'updated_at': now() - 3600, 'certs': []},
    }


def build_port_baseline() -> dict:
    """v3.0.2 — listening-port baseline for new-port-detected webhook.
    Empty initial baseline; the demo doesn't simulate detections."""
    return {}


def build_ssh_key_baseline() -> dict:
    """v4 demo: authorized_keys across a few hosts so the SSH-key audit page has
    content. Includes a key REUSED on two hosts (flagged "N hosts") and a weak
    legacy ssh-dss key (flagged weak). Format is the on-disk shape the audit
    reads: {dev_id: {user: ["<type> <base64> <comment>", ...]}}."""
    def _blob(seed: str) -> str:
        # Deterministic, VALID base64 (decodes cleanly) so the audit's SHA256
        # fingerprint and key-reuse detection work on the seeded keys.
        return base64.b64encode(hashlib.sha256(('rpdemo-ssh-' + seed).encode()).digest()).decode()
    shared = 'ssh-ed25519 ' + _blob('shared-ops-bastion') + ' ops@bastion'
    return {
        'gt01': {
            'root':   [shared],                                  # reused (also on nc01)
            'deploy': ['ssh-ed25519 ' + _blob('gt01-deploy') + ' deploy@ci'],
        },
        'nc01': {
            'root':   [shared],                                  # reused (also on gt01)
            'admin':  ['ssh-rsa ' + _blob('nc01-admin') + ' admin@laptop'],
        },
        'bk01': {
            'backup': ['ssh-ed25519 ' + _blob('bk01-backup') + ' backup@nas',
                       'ssh-dss ' + _blob('legacy-dss') + ' legacy@old-host'],  # weak (ssh-dss)
        },
        'pmx01': {
            'root':   ['ssh-ed25519 ' + _blob('pmx01-root') + ' alice@workstation'],
        },
    }


def build_brute_force() -> dict:
    """v3.0.2 — sshd auth-failure tracker. Empty in demo (no real auth)."""
    return {}


def build_proxmox_snapshot_cache() -> dict:
    """v3.0.2 — Proxmox snapshot cache. Empty unless Proxmox is set up."""
    return {}


def build_uptime() -> dict:
    """v3.0.2 — 7-day uptime history for the Fleet roster stripe.

    Without this, the Fleet roster shows "unknown" for every day until
    real heartbeats accumulate. For a static demo with no live agents,
    that's a bad first impression — the page looks broken.

    Seeds a deterministic synthetic history: every monitored agented
    device gets one 'up' event at the start of each of the past 7 days
    plus a closing 'up' just before now. One device gets a believable
    outage to make the stripe visually varied.
    """
    DAY = 86400
    now_ts = now()
    today_start = now_ts - (now_ts % DAY)
    out = {}
    for i, dev in enumerate(FAKE_DEVICES):
        if dev.get('agentless'):
            continue
        # bk01 is unmonitored in the demo — skip per the handler's logic
        if dev['id'] == 'bk01':
            continue
        rng  = _seeded_random(dev['id'], 'uptime')
        events = []
        # Insert a believable outage on day 4 (3 days ago) for hosts
        # whose hash places them in the "had an incident" bucket.
        had_outage_day = rng.randint(1, 5) if rng.random() < 0.4 else -1
        for d in range(7):
            day_start = today_start - (6 - d) * DAY
            events.append({'ts': day_start + rng.randint(60, 1800), 'online': True})
            if d == had_outage_day:
                start  = day_start + rng.randint(7200, 64800)
                length = rng.randint(300, 1500)
                events.append({'ts': start,            'online': False})
                events.append({'ts': start + length,   'online': True})
        events.append({'ts': now_ts - 30, 'online': True})
        out[dev['id']] = {'name': dev['name'], 'events': events}
    return out


def build_config() -> dict:
    """Server config — v3.0.2 schema.

    Demonstrates the new multi-webhook editor with two destinations
    (a Discord-shaped one and a Pushover one with placeholder creds),
    plus the v3.0.2 reliability config: audit log retention, scheduled
    backup, session TTLs.
    """
    cfg = {
        'server_name':       'RemotePower Demo',
        'server_version':    CURRENT_VERSION,
        'agent_version':     CURRENT_VERSION,
        'remember_me_default': True,

        # v3.0.2 multi-webhook destinations. The legacy webhook_url is
        # left empty; new setups should use webhook_urls. Pushover creds
        # are placeholders (the demo is read-only — no real fires).
        'webhook_url':       '',
        'webhook_urls': [
            {
                'id':      'wh_discord_demo',
                'name':    'Discord — operations channel',
                'url':     'https://discord.com/api/webhooks/000000000000000000/demo-not-a-real-webhook',
                'format':  'discord',
                'enabled': True,
            },
            {
                'id':           'wh_pushover_demo',
                'name':         'Pushover — critical only',
                'url':          'https://api.pushover.net/1/messages.json',
                'format':       'pushover',
                'enabled':      True,
                'min_priority': 2,                    # critical only
                'pushover_token': 'apDEMO_TOKEN_NOT_REAL',
                'pushover_user':  'uDEMO_USER_NOT_REAL',
            },
            # 8.0.0: Apprise forwards to whichever services are set up behind its key (the key is part of the address)
            {
                'id':      'wh_apprise_demo',
                'name':    'Apprise — family chat',
                'url':     'https://apprise.lab/notify/demo-not-a-real-key',
                'format':  'apprise',
                'enabled': True,
            },
        ],

        # Default metric thresholds — same as production defaults
        'metric_thresholds': {
            'mem_warn_percent': 85, 'mem_crit_percent': 95,
            'disk_warn_percent': 80, 'disk_crit_percent': 90,
            'swap_warn_percent': 20, 'swap_crit_percent': 50,
            'cpu_warn_load_ratio': 1.5, 'cpu_crit_load_ratio': 3.0,
        },

        # v6.2.2 — a few Alert-parameter tunables (Settings → Alert parameters)
        # set slightly off their defaults so the page demos real customization.
        # Keys are from app.js _ALERT_PARAM_FIELDS / handle_config_save's int
        # loop: TLS warn/crit earlier than stock (14/3), grade cutoffs raised
        # a notch (90/70), thermal alert lowered to 80 °C (85), offline after
        # 4 missed polls (5).
        'tls_warn_days':            21,
        'tls_crit_days':            5,
        'health_grade_good':        92,
        'health_grade_fair':        72,
        'temp_alert_threshold_c':   80,
        # v7.4.3 (#49): how busy a disk may be. Set, so the Hardware tab's Disk I/O table has lines to
        # colour against and the Alert parameters page shows values.
        'diskio_warn_percent':      85,
        'diskio_crit_percent':      98,
        'diskio_sustain':           5,
        # 7.4.9: how much of the CPU time may go to waiting for storage or to the hypervisor, and for how many reports in a row
        'iowait_warn_percent':      25,
        'iowait_crit_percent':      50,
        'steal_warn_percent':       10,
        'steal_crit_percent':       25,
        'cpu_time_sustain':         3,
        # v7.4.4 (#54): how warm a drive may get, for each type. Set, so the Hardware tab has lines to
        # colour the temperatures against and Alert parameters shows values.
        'drivetemp_hdd_warn_c':     45,
        'drivetemp_hdd_crit_c':     50,
        'drivetemp_ssd_warn_c':     65,
        'drivetemp_ssd_crit_c':     70,
        'drivetemp_nvme_warn_c':    70,
        'drivetemp_nvme_crit_c':    80,
        # v7.0.2: was 4, which with the seeded 60s poll_interval put the whole
        # fleet OFFLINE ~5 minutes after a seed — max(online_ttl 300, 60*4) + 10
        # grace = 310s, against last_seen values 5-90s old. A public demo spent
        # every minute but the first showing 15 of 18 hosts dead, and patch %,
        # fleet health, SLA and Needs-Attention are all computed over the ONLINE
        # set, so they were computed over two hosts. 6 missed polls against the
        # 300s poll_interval build_devices now writes gives a 1810s window, which
        # outlives both the 2-minute re-seed timer install-demo.sh installs and
        # the 30-minute cron this file's docstring describes.
        'offline_missed_polls':     6,

        # v3.0.2 — audit log age-based retention
        'audit_log_retention_days': 90,

        # v3.0.2 — configurable session TTLs (defaults match production)
        'session_ttl_short': 86400,        # 24h without remember-me
        'session_ttl_long':  2592000,      # 30d with remember-me

        # v3.0.2 — scheduled backup of /var/lib/remotepower
        'backup_enabled':         True,
        'backup_path':            str(TARGET_DIR / 'backups'),
        'backup_retention_days':  14,

        # v3.6.0 — Proxmox backup recency threshold (drives proxmox_backup NA)
        'proxmox_backup_warn_days': 7,

        # v3.7.0 — change approval (maker-checker). Enabled, and a different
        # admin must approve (no self-approval) so the demo's pending
        # confirmations are meaningful.
        'change_approval_enabled':  True,
        'change_approval_no_self':  True,

        # v3.7.0 — audit log forwarding to a SIEM. Disabled in the demo, with
        # placeholder (non-real, non-routable) targets so the editor renders
        # populated. No real fires happen in read-only mode anyway.
        'audit_forward_enabled': False,
        'audit_forward_mode':    'http',
        'audit_forward_url':     'https://siem.example.invalid/ingest',
        'audit_forward_token':   'PLACEHOLDER_NOT_REAL',
        'audit_forward_host':    'siem.example.invalid',
        'audit_forward_port':    514,
        'audit_forward_tcp':     False,

        # v7.0.2 — the units every host in scope should be watching. Read by
        # handle_service_baselines straight off config; with none set, the
        # Services page's Baselines panel said "No baselines yet".
        # `scope` is _validate_key_scope's shape: {'type': groups|tags|sites,
        # 'values': [...]} or {'type': 'all'}.
        'service_baselines': [
            {'id': _stable_hex('svcbase', 'fleet', nbytes=6),
             'name': 'Fleet minimum',
             'units': ['remotepower-agent.service', 'sshd.service'],
             'scope': {'type': 'all'}},
            {'id': _stable_hex('svcbase', 'web', nbytes=6),
             'name': 'Web tier',
             'units': ['nginx.service', 'fail2ban.service'],
             'scope': {'type': 'tags', 'values': ['web', 'proxy']}},
            {'id': _stable_hex('svcbase', 'storage', nbytes=6),
             'name': 'Storage tier',
             'units': ['smbd.service', 'zfs-zed.service', 'restic-backup.timer'],
             'scope': {'type': 'groups', 'values': ['storage']}},
        ],

        # v7.0.2 — availability objects for the SLO page. Each aggregates the
        # monitors that name its id in their `slo_ids`, so the two must agree;
        # _demo_monitors() attaches them. Field names + the 'slo-' id prefix
        # come from handle_config_save's slo_objects validator (the prefix
        # keeps the id non-numeric, since it travels through data-arg).
        'slo_objects': [
            {'id': 'slo-public-web', 'name': 'Public web availability',
             'target_pct': 99.9, 'window_days': 30,
             'description': 'Everything a visitor touches: the reverse proxy '
                            'and the Nextcloud endpoint behind it.'},
            {'id': 'slo-internal', 'name': 'Internal services',
             'target_pct': 99.0, 'window_days': 30,
             'description': 'Git, DNS and the databases the lab runs on.'},
        ],

        # v7.0.2 — custom check definitions. /api/checks/custom read straight
        # off this key and returned zero, so the Checks page's custom section
        # was empty and no host could report a custom_check_results row that
        # matched anything. See _DEMO_CUSTOM_CHECKS for the shape. 8.0.2: and the two registry checks of the Windows host (_demo_registry_checks).
        'custom_checks': _demo_custom_checks(),

        # v7.0.2 — saved report definitions. Read off config by
        # handle_report_defs_list; with none the Reports page offered only the
        # ad-hoc button. Sections are from reports_handlers._REPORT_SECTIONS;
        # `enabled` stays False so the demo never tries to email anybody.
        'report_definitions': [
            {'id': _stable_hex('reportdef', 'monthly', nbytes=6),
             'name': 'Monthly posture — board pack',
             'sections': ['devices', 'sla', 'patches', 'cve', 'health',
                          'compliance', 'period'],
             'format': 'json', 'cron': '0 7 1 * *', 'enabled': False,
             'recipients': ['ops@example.invalid'], 'destinations': [],
             'site': ''},
            {'id': _stable_hex('reportdef', 'weekly-edge', nbytes=6),
             'name': 'Weekly — London edge site',
             'sections': ['devices', 'attention', 'posture'],
             'format': 'csv', 'cron': '0 8 * * 1', 'enabled': False,
             'recipients': ['edge-oncall@example.invalid'], 'destinations': [],
             'site': SITE_EDGE},
        ],

        # v3.11.0 software policy: the RULES live in software_policy.json, not
        # here — see build_software_policy(). This config key was read by
        # nothing, which is why the Software Policy page showed "0 rules ·
        # 4 violations": findings with no rule that could have produced them.

        # v3.13.0 — drift config: global default + named profiles + assignments.
        'drift': {
            'enabled': True,
            'default_watched_files': [
                '/etc/ssh/sshd_config', '/etc/sudoers', '/etc/fstab',
                '/etc/crontab', '/etc/hosts', '/etc/resolv.conf',
            ],
            'profiles': [
                {'id': 'dp_web', 'name': 'Web servers',
                 'files': ['/etc/nginx/nginx.conf', '/etc/ssh/sshd_config',
                           '/etc/letsencrypt/cli.ini', '/etc/hosts',
                           '/etc/nginx/conf.d/'],
                 'created': now() - 86400 * 30, 'updated': now() - 86400 * 4},
                {'id': 'dp_db', 'name': 'Database hosts',
                 'files': ['/etc/mysql/my.cnf', '/etc/ssh/sshd_config', '/etc/fstab'],
                 'created': now() - 86400 * 20, 'updated': now() - 86400 * 2},
            ],
            'assignments': [
                {'scope_type': 'tag',    'scope_value': 'web',  'profile_id': 'dp_web'},
                {'scope_type': 'device', 'scope_value': 'nc01', 'profile_id': 'dp_db'},
            ],
        },

        # v3.14.0 — exposed-secrets scanning on (so the Secrets page shows the
        # seeded findings as active rather than "scanning is off").
        'secrets_scan_enabled': True,

        # v3.4.2 — access watch: events fired outside business hours surface in
        # Needs-Attention. Window + watched events match build_after_hours_hits.
        'after_hours': {
            'enabled':  True,
            'events':   ['recent_login', 'new_port_detected', 'command_run'],
            'start':    '09:00',
            'end':      '17:00',
            'workdays': [0, 1, 2, 3, 4],
        },

        # v4.7.0 — homelab software integrations. show_homelab is the enterprise
        # kill switch (default on). The instances + their last poll results live
        # in _DEMO_INTEGRATIONS / build_integrations_state; integration_notified
        # marks the already-down ones so the first real poll doesn't re-alert.
        'show_homelab':          True,
        'integrations':          _DEMO_INTEGRATIONS,
        # Belt and braces beside the stamped cadence markers: a demo left
        # running without the re-seed timer would otherwise poll all 19 .lab
        # instances 5 minutes after the seed and replace 13 ok / 4 warning /
        # 1 critical with 19 critical "Name or service not known". An hour
        # matches how often these curated results actually change: never.
        'integrations_interval': 3600,
        'monitor_interval':      3600,
        'integration_notified':  {i['id']: True for i in _DEMO_INTEGRATIONS
                                  if _DEMO_INTEG_RESULTS[i['id']][0] != 'ok'},

        # ── v5.1–v5.6 opt-in features — enabled so the demo shows them
        # populated. The demo runs read-only (RP_READ_ONLY=1) so no mutation /
        # execution actually happens regardless of these being on.

        # v5.3.0 — built-in helpdesk. Mailbox ingest is OFF (no real IMAP in the
        # demo) but the SLA policy + auto-reply are configured so the page is
        # fully populated.
        'tickets_enabled':       True,
        'ticket_sla':            {'1': 1.0, '2': 4.0, '3': 24.0, '4': 72.0},
        'ticket_imap': {
            'enabled':    False,
            'host':       'mail.acme-hosting.example',
            'port':       993,
            'username':   'support@acme-hosting.example',
            'folder':     'INBOX',
            'use_ssl':    True,
            'verify_tls': True,
            'interval':   300,
        },
        'ticket_autoreply': {
            'enabled': True,
            'subject': 'We received your request — [#{{number}}]',
            'body':    'Thanks for contacting support. Your ticket #{{number}} is '
                       'logged and a technician will follow up shortly.',
        },

        # v5.4.0 — Billing / time-tracking. The Billing page is admin/finance
        # only by design; the demo ships a read-only 'finance' login so visitors
        # can see it (see build_users). Time-logging on tickets + the weekly
        # timesheet stay available to everyone regardless.
        'billing_enabled':       True,

        # v5.6.0 — Provisioning blueprint catalog. iac_execute shows the
        # server-side Terraform plan/apply UI; harmless in the read-only demo
        # (no terraform binary, no real cloud creds).
        'show_provisioning':     True,
        'iac_execute_enabled':   True,

        # v5.6.0 — Knowledge base (also a RAG source).
        'kb_enabled':            True,
        # v7.0.0: the demo runs autonomy in SHADOW. Enabling the module is what
        # makes the page reachable at all — and the empty-install a11y and
        # page-smoke sweeps walk the seeded stack, so a gated page that the
        # demo never switches on is simply unreachable to them.
        'autonomy_enabled':      True,
        # SSH gateway: module on so its page is reachable to the seeded sweeps.
        'sshgw_enabled':         True,
        'sshgw_public_host':     'gw.demo.example',
        'sshgw_public_port':     2222,
        # 8.0.0: the Traffic view is on so its tab, its drawer section and the sweeps that walk the seeded stack can reach it; the watch list holds what gt01 and
        # pmx01 trip (see _DEMO_TRAFFIC).
        'traffic_module_enabled': True,
        'traffic_every':         60,
        # 8.0.0: Detections is on for the same reason: its tab on the Threat Intel page, the alerts it raises and the sweeps that walk the seeded stack. The rules are the defaults,
        # and what they found is what the rules themselves find over the demo's traffic, events and Threat Intel (build_detections).
        'detections_module_enabled': True,
        # 8.0.4: the AI hunt with a local model and blocking set up, two hosts ticked; off, so the demo calls no model
        'ai_hunt': {'enabled': False, 'provider': 'local', 'local_kind': 'ollama', 'base_url': 'http://localhost:11434/v1', 'model': _DEMO_AI_MODEL,
                    'auto_block': True, 'block_where': 'host', 'hosts': [f[0] for f in _DEMO_AI_FINDINGS]},
        'last_detections_run':   now() - 130,
        # 8.0.2: the security news watch is configured and off: its feed is an address that never resolves, and the card on the CVE page shows what build_news_watch holds.
        'news_watch': {'enabled': False, 'feeds': [_DEMO_NEWS_FEED], 'scope': 'relevant', 'action': 'scan', 'words': [], 'critical_words': [], 'rescan_hours': 0},
        # 8.0.0: automatic container image updates, in shadow mode: the card and the receipts have something to show and no command is queued for a host
        # that has no agent to run it. The images are the ones build_image_updates lists; databases are left out.
        'image_autoupdate': {
            'mode': 'shadow', 'include': ['nextcloud:*', 'homeassistant/*', 'prom/*', 'grafana/*', 'vaultwarden/*'], 'exclude': ['postgres:*', 'mariadb:*'],
            'period': '', 'max_hosts_per_run': 2, 'verify_after_min': 10, 'rollback': True,
        },
        'traffic_watch': [
            {'kind': 'ip', 'value': '185.220.101.45', 'label': 'A Tor relay'},
            {'kind': 'cidr', 'value': '185.220.100.0/22', 'label': 'Tor relays'},
            {'kind': 'port', 'value': '23', 'label': 'Telnet is not used on this network'},
            {'kind': 'proc', 'value': 'nc', 'label': 'netcat'},
        ],
        # Threat Intel: lookups and auto-block on, so the page shows scores,
        # reports and blocks. No provider keys: the demo never calls out.
        'ip_intel': {'lookup_enabled': True, 'report_enabled': True,
                     'block_enabled': True, 'sensor_enabled': True,
                     # v7.4.0 firewall sources: on, so the card is ticked beside the
                     # firewall rows the intake document carries
                     'appliance_enabled': True,
                     # v7.3.0 edge feeds: on, with no token, so the page shows its state
                     # and nothing ever calls out.
                     'edge_enabled': True, 'edge_account_id': 'd' * 32,
                     'edge_workers': ['trap-sink'],
                     # the edge blocklist: on, with no token that can edit lists, so the
                     # page shows a finished sync and nothing ever calls out
                     'edgelist_enabled': True},

        # Host file manager — browse/read/edit host files from the device drawer
        # under an allow-listed set of roots (command-perm gated, audited).
        'file_manager': {
            'enabled': True,
            'roots':   ['/etc', '/var/log', '/opt', '/srv', '/home', '/usr/local'],
        },

        # ── v6.1.0 coverage fill: previously-unseeded config surfaces ──────
        # Schemas verified directly against the handlers that read them
        # (handle_config_save / _execute_monitor_checks / etc in api.py) —
        # field names below are NOT guesses (e.g. it's `via_satellite`, not
        # `satellite_id`; `steps`, not `http_flow_steps`; escalation/oncall
        # are two separate keys, not one).

        # Active monitors (Monitor page + satellite-probed checks).
        'monitors': _demo_monitors(),

        # Backup freshness watch (device-drawer Backups card + 3-2-1 score).
        # State lives in backup_state.json, keyed "<device_id>:<path>".
        'backup_monitors': [
            {'path': '/mnt/backup/restic-repo', 'label': 'Restic repo (backup.lab)',
             'max_age_hours': 26, 'tool': 'restic',
             'verify_enabled': True, 'verify_max_age_hours': 168},
            {'path': '/mnt/data/nextcloud-dump.sql.gz', 'label': 'Nextcloud DB dump',
             'max_age_hours': 24, 'tool': 'tar', 'verify_enabled': False},
            {'path': '/tank/backups', 'label': 'TrueNAS replicated snapshots',
             'max_age_hours': 48, 'tool': 'auto',
             'verify_enabled': True, 'verify_max_age_hours': 168,
             'restore_drill_enabled': True, 'restore_sample_path': '/tank/backups/latest',
             'restore_drill_max_age_hours': 336},
        ],

        # Mail round-trip probe (single global probe).
        'mailflow': {
            'enabled': True, 'to_address': 'mailcheck@nginx.lab',
            'imap_host': 'nginx.lab', 'imap_port': 993, 'imap_user': 'mailcheck',
            'imap_folder': 'INBOX', 'imap_ssl': True, 'imap_verify_tls': True,
            'max_latency_seconds': 120,
        },

        # Certificate-Transparency watch.
        'ct_watch_domains': ['nginx.lab'],

        # Quiet hours (do-not-disturb window for notifications).
        'quiet_hours': {'enabled': True, 'start': '22:00', 'end': '07:00',
                         'min_severity': 'high'},

        # 7.4.9: named time periods. A maintenance window follows the second one (see build_maintenance); the others are there to
        # pick from for quiet hours, after-hours detection and the ticket SLA clock.
        'time_periods': [
            {'id': 'tp-0ff1ce01', 'name': 'Office hours (Copenhagen)', 'tz': 'Europe/Copenhagen', 'tz_offset_min': None,
             'weekly': {str(d): [[510, 1020]] for d in range(5)},
             'holidays': ['2026-12-24', '2026-12-25', '2026-12-31']},
            {'id': 'tp-c4a9e001', 'name': 'Sunday change window', 'tz': 'Europe/Copenhagen', 'tz_offset_min': None,
             'weekly': {'6': [[120, 300]]}, 'holidays': []},
            {'id': 'tp-a1c0ffee', 'name': 'Night shift', 'tz': 'UTC', 'tz_offset_min': None,
             'weekly': {'0': [[1320, 1440]], '1': [[0, 420], [1320, 1440]], '2': [[0, 420], [1320, 1440]], '3': [[0, 420], [1320, 1440]],
                        '4': [[0, 420], [1320, 1440]], '5': [[0, 420]]}, 'holidays': []},
        ],

        # Escalation tiers + on-call rotation (two separate config keys).
        'escalation': {'enabled': True,
                        'tiers': [{'after_minutes': 15},
                                  {'after_minutes': 60, 'target': 'wh_pushover_demo'}],
                        'severities': ['critical', 'high']},
        'oncall': {'enabled': True, 'contacts': ['alice', 'bob'],
                   'rotation_days': 7, 'anchor': now() - 86400 * 3},

        # Alert → runbook links (event name, or "check:<id>", -> KB article id).
        'alert_runbooks': {
            'backup_stale':  'kb_' + _stable_hex('kb', 5, nbytes=3)[:5],
            'monitor_down':  'kb_' + _stable_hex('kb', 2, nbytes=3)[:5],
        },

        # Patch-compliance SLA rules (state lives in patch_age.json).
        'patch_sla': [
            {'match_type': 'tag', 'pattern': 'critical', 'sec_days': 7, 'all_days': 30},
            {'match_type': 'all', 'sec_days': 14, 'all_days': 60},
        ],

        # 8.0.2: software metering with the cost of a licence (Reports > Software metering), in the form the settings save writes: a name, the licences owned, aliases that
        # count as the same software and, when there is one, the cost of a licence as text with two decimals. A host counts once for a rule whatever the number of its
        # packages that match, and the amounts are in the currency of the billing settings (EUR). Photoshop is installed on both workstations and one licence is owned, so
        # one is to buy; Microsoft 365 is on the Windows host and, as Word, Excel and the rest, on the Mac, with licences to spare and a price; Slack has licences to spare and
        # no price, so its cost columns show a dash and the total counts one rule without a cost.
        'software_meters': [
            {'name': 'Adobe Photoshop', 'limit': 1, 'unit_cost': '19.99'},
            {'name': 'Microsoft 365', 'limit': 5, 'aliases': ['Microsoft Word', 'Microsoft Excel'], 'unit_cost': '123.45'},
            {'name': 'Slack', 'limit': 10},
        ],

        # Container-image CVE scanning toggle (findings live in image_cves.json).
        'image_scan_enabled': True,

        # Saved custom-check bundles (script_ids must exist in custom_scripts.json
        # — reuses the ids build_custom_scripts() already mints).
        'monitoring_profiles': [
            {'id': 'mp_' + _stable_id('monprofile', 'storage-baseline', length=8),
             'name': 'Storage baseline',
             'script_ids': ['cs_' + _stable_id('custom_script', 'Check ZFS scrub age', length=11),
                             'cs_' + _stable_id('custom_script', 'Backup repo integrity', length=11)],
             'created': now() - 86400 * 40, 'created_by': 'alice'},
        ],

        # RDP remote-access action + customer self-service portal.
        'rdp_enabled':     True,
        'portal_enabled':  True,
        'portal_base_url': 'https://demo.example.com/portal',
        # master-improvement-scoping #84 — portal submissions queue for operator
        # approval (build_portal_ticket_queue seeds the pending queue).
        'portal_ticket_approval_required': True,

        # ── v6.2.3 coverage fill: flags for the newly-seeded stores ────────
        # WAN watch (wan_state.json), PII inventory (pii_findings.json) and
        # disk-usage explain (disk_usage.json) each report `enabled` from
        # config — without these the seeded pages render as "off".
        'wan_watch_enabled': True,
        'pii_scan_enabled':  True,
        'du_scan_enabled':   True,

        # Proxmox connector — cosmetically "configured" but DISABLED (no
        # token secret, proxmox_enabled False), so Containers/Virtualization
        # pages never make a live outbound call to the fake host even on a
        # plain GET (read-only mode only blocks mutations, not GETs — see the
        # opnsense note on the fw01 device record in build_devices()).
        'proxmox_enabled':            False,
        'proxmox_lifecycle_enabled':  False,
        'proxmox_host':               'proxmox.lab',
        'proxmox_node':               'pmx01',
        'proxmox_token_id':           'root@pam!remotepower',
        'proxmox_token_secret':       '',
        'proxmox_verify_tls':         True,
    }
    # The administrator's defaults (not a lock): see DEMO_LOOK. Nothing is written for the product's own, so a plain seed is what it was.
    if DEMO_LOOK != 'classic':
        cfg['brand_look'] = DEMO_LOOK
    if DEMO_TYPEFACE != 'system':
        cfg['brand_typeface'] = DEMO_TYPEFACE
    # Every maintenance sweep is "already run" as of this seed — see
    # _cadence_markers() for why an unstamped demo repaints itself the moment
    # somebody loads a page.
    _t = now()
    for _marker in _cadence_markers():
        cfg[_marker] = _t
    return cfg


def build_links() -> dict:
    """External-links page samples.

    v6.4.3: this returned a LIST keyed `id`/`label` and the server reads a DICT
    keyed by link id, projecting `title` — so `_links_load()` discarded the whole
    thing (`return s if isinstance(s, dict) else {}`) and the Links page rendered
    empty on every demo instance ever built. The seeder's own docstring warns
    about exactly this class; it had it too.

    Nothing caught it because `test_seed_guard.py` accepts dict OR list, so a
    container-type flip was explicitly permitted. The field names below are the
    ones `handle_links_list` actually projects, not the ones that looked right.

    No emoji icons — CLAUDE.md forbids emoji in the UI.
    """
    now = int(time.time())
    rows = [
        ('l1', 'Monitoring', 'Grafana',           'https://prometheus.lab/grafana',
         'Fleet dashboards and long-term metrics', 'internal'),
        ('l2', 'Monitoring', 'Prometheus',        'https://prometheus.lab',
         'Scrape targets and alert rules', 'internal'),
        ('l3', 'Storage',    'TrueNAS',           'https://truenas.lab',
         'Pool health, snapshots and replication', 'internal'),
        ('l4', 'Network',    'OPNsense',          'https://opnsense.lab',
         'Firewall rules, VPN and DHCP leases', 'internal'),
        ('l5', 'Network',    'UniFi controller',  'https://10.0.0.50',
         'Switches, APs and client sessions', 'internal'),
        ('l6', 'Services',   'Pi-hole admin',     'https://pihole.lab/admin',
         'DNS sinkhole stats and blocklists', 'internal'),
        ('l7', 'Services',   'Vaultwarden',       'https://vaultwarden.lab',
         'Team password vault', 'internal'),
    ]
    return {
        lid: {
            'id': lid, 'title': title, 'url': url, 'description': desc,
            'category': cat, 'scope': scope,
            'created_by': 'alice', 'created_at': now - 86400 * (i + 3),
        }
        for i, (lid, cat, title, url, desc, scope) in enumerate(rows)
    }


# ─── Main ─────────────────────────────────────────────────────────────────────


# The software RAID arrays of the two hosts whose storage health lists an mdadm array: the NAS's boot mirror and the two disks of the backup host.
_DEMO_RAID = {'tnas': [{'name': 'md0', 'state': 'active', 'level': 'raid1', 'devices': 'sdf1[1] sde1[0]'}],
              'bk01': [{'name': 'md0', 'state': 'active', 'level': 'raid1', 'devices': 'sdb1[1] sda1[0]'}]}


def _hardware_extras(dev_id: str, ts: int) -> dict:
    """7.5.0: the rest of what the Linux agent files in a host's hardware record, so the pages that read it have something to show:
    certificate files (a Checks row, a Needs-attention item, a risk factor, a line in the compliance TLS control and the advisory),
    the local accounts (the administrative-privilege control and a risk factor) and the DMI inventory (the AI index). No random
    draw here: build_hardware's serials depend on its draw order.

    The dates are relative to `ts`. git.example.org's certificate is about to expire and legacy.example.org's already has; the third
    host's file sits in the CA bundle, which every reader leaves out, so it shows the rule at work."""
    DAY = 86400
    out: dict = {}
    certs = {
        'gt01': [('/etc/letsencrypt/live/git.example.org/fullchain.pem', 'git.example.org', 9 * DAY),
                 ('/etc/nginx/ssl/legacy.crt', 'legacy.example.org', -2 * DAY)],
        'nc01': [('/etc/letsencrypt/live/cloud.example.org/fullchain.pem', 'cloud.example.org', 62 * DAY)],
        'jf01': [('/etc/jellyfin/ssl/jf.pem', 'media.example.org', 40 * DAY),
                 ('/etc/ssl/certs/ca-example.crt', 'Example Root CA', -30 * DAY)],
    }
    if dev_id in certs:
        out['cert_files'] = [{'path': p, 'subject': f'CN = {cn}', 'issuer': "C = US, O = Let's Encrypt, CN = R11",
                              'not_after': ts + delta} for p, cn, delta in certs[dev_id]]
    if dev_id == 'tnas':
        # as get_local_accounts reports them (it needs root for the password column): one account with no password, a second UID 0
        out['accounts'] = [
            {'user': 'root', 'uid': 0, 'shell': '/bin/bash', 'home': '/root', 'login': True, 'locked': False, 'sudo': False,
             'age_days': 410, 'flags': []},
            {'user': 'admin', 'uid': 1000, 'shell': '/bin/bash', 'home': '/home/admin', 'login': True, 'locked': False,
             'sudo': True, 'age_days': 90, 'flags': ['sudo']},
            {'user': 'scan', 'uid': 1001, 'shell': '/bin/bash', 'home': '/home/scan', 'login': True, 'locked': False,
             'sudo': False, 'age_days': 1500, 'flags': ['empty_password', 'stale_password']},
            {'user': 'toor', 'uid': 0, 'shell': '/bin/sh', 'home': '/root', 'login': True, 'locked': False, 'sudo': False,
             'age_days': 2100, 'flags': ['uid0', 'stale_password']},
        ]
    # the BIOS each of the three reports (the kernel's three DMI strings): the hypervisor's was released in 2021, the oldest of the demo
    _DEMO_BIOS = {'pmx01': {'vendor': 'Dell Inc.', 'version': '2.12.2', 'date': '07/08/2021'},
                  'tnas': {'vendor': 'American Megatrends International, LLC.', 'version': '2.4', 'date': '03/05/2022'},
                  'gt01': {'vendor': 'Intel Corp.', 'version': 'FNCML357.0059.2023.0517.1101', 'date': '05/17/2023'}}
    inventory = {
        'pmx01': ({'manufacturer': 'Dell Inc.', 'product': 'PowerEdge R740', 'serial': 'DEMO-R740-0001'},
                  [('A%d' % i, '32 GB', 'DDR4', '2933 MT/s', 'Samsung') for i in range(1, 9)]),
        'tnas': ({'manufacturer': 'Supermicro', 'product': 'X11SSH-F', 'serial': 'DEMO-X11-0002'},
                 [('DIMMA%d' % i, '16 GB', 'DDR4', '2666 MT/s', 'Micron') for i in (1, 2, 3, 4)]),
        'gt01': ({'manufacturer': 'Intel Corporation', 'product': 'NUC10i7FNH', 'serial': 'DEMO-NUC-0003'},
                 [('ChannelA-DIMM0', '16 GB', 'DDR4', '3200 MT/s', 'Kingston'), ('ChannelB-DIMM0', '16 GB', 'DDR4', '3200 MT/s', 'Kingston')]),
    }
    if dev_id in inventory:
        system, mods = inventory[dev_id]
        out['_dmi'] = {'system': system, 'bios': _server_module('bios_info').clean(_DEMO_BIOS[dev_id]), 'memory': [
            {'locator': loc, 'size': size, 'type': kind, 'speed': speed, 'manufacturer': maker, 'serial': f'DEMO-DIMM-{dev_id}-{i}'}
            for i, (loc, size, kind, speed, maker) in enumerate(mods)]}
    return out


def build_hardware() -> dict:
    """v3.4.0 demo: SMART + kernel/livepatch so the device drawer's
    Health & Hardware card has something to show. One disk on the NAS is
    failing (drives the SMART alert and a red health pill); one host has a
    newer kernel installed and is waiting on a reboot."""
    # dev_id -> (disk specs as (device, health, model, reallocated_sectors),
    #            kernel-needs-reboot?)
    specs = {
        'tnas':  ([('/dev/sda', 'PASSED', 'WDC WD40EFRX',   0),
                   ('/dev/sdb', 'PASSED', 'WDC WD40EFRX',   0),
                   ('/dev/sdc', 'FAILED', 'WDC WD40EFRX',  24),   # failing
                   ('/dev/sdd', 'PASSED', 'WDC WD40EFRX',   0)], False),
        'pmx01': ([('/dev/nvme0n1', 'PASSED', 'Samsung SSD 980 1TB', 0)], True),
        'nc01':  ([('/dev/sda', 'PASSED', 'Crucial MX500',  0)], False),
        'bk01':  ([('/dev/sda', 'PASSED', 'Seagate IronWolf', 0),
                   ('/dev/sdb', 'PASSED', 'Seagate IronWolf', 0)], False),
        'gt01':  ([('/dev/sda', 'PASSED', 'Samsung SSD 870',  0)], False),
    }
    # Board/CPU/chipset temperature sensors (feeds the Thermal "hottest hosts"
    # roll-up). gt01 runs CRITICAL (≥85 °C), pmx01 runs HOT (≥75 °C) so the page
    # shows red + amber, the rest are comfortable.
    # v6.4.3: each entry is (label, current_c, crit_c). The real agent reports
    # the sensor's OWN critical threshold alongside the reading, and every
    # seeded sensor omitted it — so the Thermal table's Threshold and Headroom
    # columns rendered '—' on every demo host, and the release's dead-pin
    # handling (which compares a reading against that threshold) had nothing to
    # act on. `board temp3` is the intentional dead sensor: it reads PAST its own
    # critical limit while the host is up and heartbeating, which is exactly
    # what the Implausible flag and the one-click ignore exist for. Note 104,
    # not 127: an exact ADC rail is DROPPED at ingest and so could never render
    # as Implausible — that distinction IS the feature. A demo that cannot show
    # the headline feature is not demonstrating the release.
    temps_map = {
        'tnas':  [('CPU', 52.0, 95.0), ('Mainboard', 41.0, 85.0)],
        'pmx01': [('Package id 0', 79.0, 90.0), ('Core 0', 77.5, 90.0)],   # HOT
        'nc01':  [('CPU', 49.0, 95.0)],
        'bk01':  [('CPU', 44.0, 95.0)],
        'gt01':  [('CPU', 88.5, 90.0), ('Chipset', 63.0, 105.0),
                  ('board temp3', 104.0, 100.0)],   # CRITICAL + a dead pin
    }
    # GPUs report util/memory/temp/power/fan (feeds the fleet GPU page + Thermal
    # + Power). A rich NVIDIA + AMD spread: a gaming card, a passthrough compute
    # card running HOT, an idle media-transcode card, and an AMD render card.
    gpus_map = {
        'gt01':  [{'vendor': 'nvidia', 'name': 'NVIDIA GeForce RTX 3060',
                   'util_pct': 99, 'mem_used_mb': 9900, 'mem_total_mb': 12288,
                   'temp_c': 86.0, 'power_w': 168.0, 'fan_pct': 84}],   # HOT (≥85°C)
        'pmx01': [{'vendor': 'nvidia', 'name': 'NVIDIA RTX A2000',
                   'util_pct': 88, 'mem_used_mb': 5200, 'mem_total_mb': 6144,
                   'temp_c': 78.0, 'power_w': 64.0, 'fan_pct': 70}],   # HOT
        'jf01':  [{'vendor': 'nvidia', 'name': 'NVIDIA Quadro P2000',
                   'util_pct': 12, 'mem_used_mb': 900, 'mem_total_mb': 5120,
                   'temp_c': 44.0, 'power_w': 18.0, 'fan_pct': 30}],   # transcode idle
        'pr01':  [{'vendor': 'amd', 'name': 'AMD Radeon RX 7900 XT',
                   'util_pct': 35, 'mem_used_mb': 8000, 'mem_total_mb': 20480,
                   'temp_c': 58.0, 'power_w': 120.0, 'fan_pct': 40}],
    }
    # UPS units (feeds Power + Chargeback). pmx01 is on battery (OB) so the page
    # shows the on-battery state; both report load/runtime/draw.
    ups_map = {
        'tnas':  [{'name': 'APC Back-UPS 1500', 'status': 'OL',
                   'battery_pct': 100, 'load_pct': 38, 'runtime_s': 1980, 'power_w': 210.0}],
        'pmx01': [{'name': 'Eaton 5P 1550', 'status': 'OB DISCHRG',
                   'battery_pct': 74, 'load_pct': 52, 'runtime_s': 720, 'power_w': 305.0}],
    }
    ts = now()
    out = {}
    # Build a record for every host with ANY hardware signal — disks, sensors,
    # GPUs or UPS — not just the disk owners (e.g. jf01/pr01 have a GPU but no
    # tracked disk). Disk owners keep their exact _seeded_random draw order so
    # build_smart_history can re-derive the same serials.
    all_ids = list(dict.fromkeys(
        list(specs) + list(temps_map) + list(gpus_map) + list(ups_map)))
    for dev_id in all_ids:
        disk_specs, reboot = specs.get(dev_id, ([], False))
        rng = _seeded_random('hardware', dev_id)
        disks = []
        for device, health, model, realloc in disk_specs:
            failed = (health != 'PASSED') or realloc > 0
            # v7.4.4 (#54): the kind of drive, as the Linux agent reads it from smartctl.
            media = ('nvme' if device.startswith('/dev/nvme')
                     else 'ssd' if ('SSD' in model or 'MX500' in model) else 'hdd')
            disks.append({
                'device': device, 'health': health, 'model': model, 'media': media,
                'serial': f"S{rng.randint(10**9, 10**10 - 1)}",
                'reallocated_sectors':   realloc,
                'pending_sectors':       rng.randint(1, 4) if realloc else 0,
                'offline_uncorrectable': 0,
                'temperature_c':  rng.randint(30, 44),
                'power_on_hours': rng.randint(8000, 41000),
                'failed': failed,
            })
        running = '6.1.0-21-amd64'
        latest  = '6.1.0-27-amd64' if reboot else running
        rec = {
            'smart':  disks,
            'kernel': {'running': running, 'latest_installed': latest,
                       'reboot_for_kernel': reboot},
            'ts': ts,
        }
        # v7.4.4 (#54): the second NAS disk runs at 47 °C, over the fleet's 45 for a hard disk, so the
        # Hardware tab colours it, Needs attention names it and the alerts inbox has its warning. No
        # random draw: the serials must stay as build_smart_history replays them.
        if dev_id == 'tnas':
            hot = next(d for d in disks if d['device'] == '/dev/sdb')
            hot['temperature_c'] = 47
            rec['_drive_temp'] = {hot['serial']: {'l': 'warning', 'm': 0}}
        if dev_id in temps_map:
            # Same shape a real agent report lands in: board/CPU sensors live
            # under `hardware`, unlike smart/gpus which sit at the top level.
            rec['hardware'] = {'temps': [{'label': lbl, 'current_c': c,
                                          'crit_c': crit}
                                         for lbl, c, crit in temps_map[dev_id]]}
        # v7.4.9 (#54): the disks' own drivetemp sensors, as the Linux agent reports them. Each is named
        # `drivetemp-scsi-<host>-<address>/temp1`, reads what the disk's SMART row reads, and carries `drive`, the disk's
        # name, when the agent could tell which disk it is. The last disk of each host that has one is sent without
        # `drive`, so the Thermal page also shows a sensor whose disk is not identified. No random draw here.
        if dev_id in ('tnas', 'bk01', 'nc01') and disks:
            sensors = rec.setdefault('hardware', {}).setdefault('temps', [])
            for i, d in enumerate(disks):
                entry = {'label': f'drivetemp-scsi-{i}-0/temp1', 'current_c': float(d['temperature_c'])}
                if not (i == len(disks) - 1 and dev_id != 'nc01'):
                    entry['drive'] = d['device'].rsplit('/', 1)[-1]
                sensors.append(entry)
        if dev_id in gpus_map:
            rec['gpus'] = gpus_map[dev_id]
        if dev_id in ups_map:
            rec['ups'] = ups_map[dev_id]
        extras = _hardware_extras(dev_id, ts)
        dmi = extras.pop('_dmi', None)
        rec.update(extras)
        if dmi:
            rec.setdefault('hardware', {}).update(dmi)           # the DMI tables sit under `hardware`, beside the sensors
        if dev_id in _DEMO_RAID:
            rec.setdefault('hardware', {})['raid'] = [dict(r) for r in _DEMO_RAID[dev_id]]       # /proc/mdstat, as the Linux agent reads it: the array's name, state, level and members
        _hardware_flags(rec)
        out[dev_id] = rec
    return out


def _hardware_flags(rec: dict) -> None:
    """Set the state flags the server's hardware ingest keeps beside a host's report (_smart_failed, _smart_failed_devs, _kernel_old,
    _temp_high, _ups_on_battery), derived from the record the same way. The Hardware roll-up, the problem list and the Data Explorer
    read these flags, not the lists, so a record without them showed no failing disk, no UPS on battery and no hot host on the demo.
    A flag is set only for a part the record reports, as the ingest does: a host with no SMART list has no `_smart_failed`."""
    if isinstance(rec.get('smart'), list):
        failed = sorted(d['device'] for d in rec['smart'] if d.get('failed'))
        rec['_smart_failed_devs'] = failed
        rec['_smart_failed'] = bool(failed)
    if isinstance(rec.get('kernel'), dict):
        rec['_kernel_old'] = bool(rec['kernel'].get('reboot_for_kernel'))
    if isinstance(rec.get('hardware'), dict):
        # 85 is the default of the temp_alert_threshold_c setting; the GPUs count toward the same line, as in the ingest.
        readings = [t.get('current_c') for t in rec['hardware'].get('temps') or []]
        readings += [g.get('temp_c') for g in rec.get('gpus') or []]
        rec['_temp_high'] = any(isinstance(v, (int, float)) and v >= 85 for v in readings)
    if isinstance(rec.get('ups'), list):
        rec['_ups_on_battery'] = any('OB' in str(u.get('status', '')) or 'BATT' in str(u.get('status', '')).upper()
                                     for u in rec['ups'])


def build_metrics_history() -> dict:
    """v3.4.0 demo: ~30 days of daily per-mount disk samples so the Forecast
    page can project disk-fill — a fast-filling Nextcloud, a media volume on
    Jellyfin climbing hard, a slow backup riser, and a flat mount (no fill)."""
    DAY = 86400
    n = 30
    # dev_id -> [(mount, total_gb, start_used_gb, gb_per_day), ...]
    plan = {
        'nc01': [('/', 100.0, 62.0, 1.1)],                                  # ~34d
        'jf01': [('/', 50.0, 20.0, 0.15), ('/media', 4000.0, 2700.0, 26.0)],  # media filling
        'bk01': [('/', 64.0, 30.0, 0.05), ('/backup', 2000.0, 980.0, 9.0)],   # backup riser
        'gt01': [('/', 80.0, 33.0, 0.0)],                                    # flat -> no fill
    }
    out = {}
    for dev_id, mounts in plan.items():
        rng = _seeded_random('mhist', dev_id)
        samples = []
        for i in range(n):
            ts = now() - (n - 1 - i) * DAY
            ms = []
            for path, total, start, perday in mounts:
                used = start + perday * i + rng.uniform(-0.2, 0.2) * max(perday, 0.1)
                used = max(0.0, min(total, round(used, 2)))
                ms.append({'path': path, 'used_gb': used, 'total_gb': total})
            samples.append({'ts': ts, 'date': time.strftime('%Y-%m-%d', time.gmtime(ts)),
                            'mounts': ms})
        out[dev_id] = {'samples': samples}
    return out


def _monitored_agented_ids():
    """Device ids that _compute_attention() will actually read — agented and
    monitored. bk01 is intentionally unmonitored, so attention-driving data
    attached to it is suppressed (don't bother seeding it there)."""
    return [d['id'] for d in FAKE_DEVICES
            if not d['agentless'] and d['id'] != 'bk01']


# ─── v3.5.0: Sites ──────────────────────────────────────────────────────────

def build_sites() -> dict:
    """v3.5.0 — sites the fleet is split across. Keyed by site id (the same
    stable ids referenced from build_devices()'s SITE_OF map). Shape mirrors
    handle_site_create: {name, slug, created, created_by}."""
    def slug(name):
        # Mirror _site_slugify: lowercase, non-alnum → '-', collapse, trim.
        out, prev_dash = [], False
        for ch in name.lower():
            if ch.isalnum():
                out.append(ch); prev_dash = False
            elif not prev_dash:
                out.append('-'); prev_dash = True
        return ''.join(out).strip('-')
    return {
        # lat/lng (v6.1.0 coverage fill) — required together for a site to
        # appear as a dot on the NOC map (handle_sites_map skips either-None).
        SITE_HQ:   {'name': 'HQ - Copenhagen', 'slug': slug('HQ - Copenhagen'),
                    'created': now() - 86400 * 300, 'created_by': 'demo',
                    'lat': 55.6761, 'lng': 12.5683},
        SITE_DC:   {'name': 'DC - Frankfurt',  'slug': slug('DC - Frankfurt'),
                    'created': now() - 86400 * 280, 'created_by': 'demo',
                    'lat': 50.1109, 'lng': 8.6821},
        SITE_EDGE: {'name': 'Edge - London',   'slug': slug('Edge - London'),
                    'created': now() - 86400 * 120, 'created_by': 'demo',
                    'lat': 51.5074, 'lng': -0.1278},
    }


# ─── v3.5.0: Backup jobs ────────────────────────────────────────────────────

def build_backup_jobs() -> dict:
    """v3.5.0 — scheduled per-device backup commands. Shape mirrors
    handle_backup_job_create."""
    name_of = {d['id']: d['name'] for d in FAKE_DEVICES}
    specs = [
        ('tnas', 'restic tank → offsite',  'restic -r /mnt/backup/restic backup /mnt/data', '0 2 * * *',  True),
        ('pmx01', 'vzdump all guests',     'vzdump --all --mode snapshot --compress zstd --storage pbs', '0 1 * * *', True),
        ('nc01', 'nextcloud db dump',      'mysqldump --single-transaction nextcloud | zstd -o /mnt/data/db/nextcloud.sql.zst', '30 2 * * *', True),
        ('gt01', 'gitea dump',             'docker compose exec -T gitea gitea dump -c /data/gitea/conf/app.ini', '0 3 * * 0', False),
    ]
    jobs = []
    for dev_id, jname, cmd, cron, enabled in specs:
        rng = _seeded_random('backupjob', dev_id)
        jobs.append({
            'id':           _stable_id('backupjob', dev_id, jname),
            'name':         jname,
            'device_id':    dev_id,
            'device_name':  name_of.get(dev_id, dev_id),
            'command':      cmd,
            'cron':         cron,
            'enabled':      enabled,
            'created':      now() - 86400 * rng.randint(30, 120),
            'created_by':   'demo',
            'last_run':     now() - rng.randint(3600, 86400),
            'last_fired_minute': None,
        })
    return {'jobs': jobs}


# ─── v3.6.0: Auto-patch policies ────────────────────────────────────────────

def build_autopatch() -> dict:
    """v3.6.0 — unattended-patch policies. Shape mirrors handle_autopatch_create
    (target.type in all|group|tag|site)."""
    specs = [
        ('Weekly infra patch',   {'type': 'group', 'value': 'infra'},    '0 3 * * 0', True,  True),
        ('Services - nightly',   {'type': 'group', 'value': 'services'}, '0 4 * * *', False, True),
        ('Edge site (London)',   {'type': 'site',  'value': SITE_EDGE},  '0 5 * * 6', True,  True),
        ('Critical hosts only',  {'type': 'tag',   'value': 'critical'}, '0 2 * * 0', True,  False),
    ]
    policies = []
    for pname, target, cron, reboot, enabled in specs:
        rng = _seeded_random('autopatch', pname)
        policies.append({
            'id':           _stable_id('autopatch', pname),
            'name':         pname,
            'target':       target,
            'cron':         cron,
            'reboot':       reboot,
            'enabled':      enabled,
            'created':      now() - 86400 * rng.randint(20, 90),
            'created_by':   'demo',
            'last_run':     now() - rng.randint(3600 * 6, 86400 * 7),
            'last_fired_minute': None,
        })
    return {'policies': policies}


# ─── v3.7.0: Ansible playbooks ──────────────────────────────────────────────

def build_ansible() -> dict:
    """v3.7.0 — stored Ansible playbooks. Shape mirrors
    handle_ansible_playbook_create."""
    harden = ('---\n'
              '- hosts: all\n'
              '  become: true\n'
              '  tasks:\n'
              '    - name: Disable root SSH login\n'
              '      lineinfile:\n'
              '        path: /etc/ssh/sshd_config\n'
              '        regexp: "^#?PermitRootLogin"\n'
              '        line: "PermitRootLogin no"\n'
              '    - name: Disable password auth\n'
              '      lineinfile:\n'
              '        path: /etc/ssh/sshd_config\n'
              '        regexp: "^#?PasswordAuthentication"\n'
              '        line: "PasswordAuthentication no"\n'
              '    - name: Restart sshd\n'
              '      service:\n'
              '        name: ssh\n'
              '        state: restarted\n')
    chrony = ('---\n'
              '- hosts: all\n'
              '  become: true\n'
              '  tasks:\n'
              '    - name: Install chrony\n'
              '      package:\n'
              '        name: chrony\n'
              '        state: present\n'
              '    - name: Enable + start chrony\n'
              '      service:\n'
              '        name: chrony\n'
              '        state: started\n'
              '        enabled: true\n')
    motd = ('---\n'
            '- hosts: all\n'
            '  become: true\n'
            '  tasks:\n'
            '    - name: Set login banner\n'
            '      copy:\n'
            '        dest: /etc/motd\n'
            '        content: "Authorised access only. Managed by RemotePower.\\n"\n')
    specs = [
        ('Harden SSH',          harden, 0,    now() - 86400 * 6),
        ('Ensure NTP (chrony)', chrony, 0,    now() - 86400 * 20),
        ('Set login banner',    motd,   None, 0),   # never run yet
    ]
    playbooks = []
    for pname, content, rc, last_run in specs:
        playbooks.append({
            'id':         _stable_id('ansible', pname),
            'name':       pname,
            'content':    content,
            'created':    now() - 86400 * 30,
            'created_by': 'demo',
            'last_run':   last_run,
            'last_rc':    rc,
        })
    return {'playbooks': playbooks}


# ─── v3.6.0: AV / malware posture ───────────────────────────────────────────

def build_av_status() -> dict:
    """v3.6.0 — endpoint AV posture per monitored device. A couple 
    trigger attention: one ClamAV infection (critical), one stale signature DB
    (>7d → warning), one rkhunter warning (>0 → warning). Shape mirrors
    _ingest_av's cleaned record."""
    out = {}
    # Per-device tuning. (clam_db_age, clam_infected, rk_warnings)
    tuning = {
        'ng01':  (1,  0, 0),
        'jf01':  (3,  2, 0),    # CRITICAL: 2 infected files quarantined
        'nc01':  (12, 0, 0),    # WARNING: signature DB 12d old
        'pi1':   (2,  0, 3),    # WARNING: rkhunter 3 warnings
        'gt01':  (4,  0, 0),
        'vw01':  (1,  0, 0),
        'ha01':  (5,  0, 0),
        'pmx01': (2,  0, 0),
        'tnas':  (6,  0, 0),
        'fw01':  (3,  0, 0),
        'pr01':  (2,  0, 0),
    }
    for dev_id in _monitored_agented_ids():
        db_age, infected, rk_warn = tuning.get(dev_id, (4, 0, 0))
        rng = _seeded_random('av', dev_id)
        out[dev_id] = {
            'collected_at': now() - rng.randint(300, 3600),
            'clamav': {
                'installed':   True,
                'db_age_days': db_age,
                'last_scan_ts': now() - rng.randint(3600, 86400),
                'infected':    infected,
                'warnings':    0,
                'last_run_ts': now() - rng.randint(3600, 86400),
            },
            'rkhunter': {
                'installed':   True,
                'warnings':    rk_warn,
                'last_run_ts': now() - rng.randint(3600, 86400 * 2),
            },
        }
    return out


# ─── v3.6.0: Proxmox per-guest backup recency ───────────────────────────────

def build_proxmox_backups() -> dict:
    """v3.6.0 — per-guest vzdump backup recency cache. Shape mirrors
    _refresh_proxmox_backup_cache's output. One guest is fresh, one is stale
    (>7d → warning), one has no backup at all (age_days None → warning)."""
    guests = [
        {'vmid': 101, 'name': 'web01',   'age_days': 1,    'last_backup': now() - 86400 * 1},
        {'vmid': 102, 'name': 'db01',    'age_days': 2,    'last_backup': now() - 86400 * 2},
        {'vmid': 103, 'name': 'cache01', 'age_days': 12,   'last_backup': now() - 86400 * 12},   # stale
        {'vmid': 104, 'name': 'mail01',  'age_days': 3,    'last_backup': now() - 86400 * 3},
        {'vmid': 110, 'name': 'old-vm',  'age_days': None, 'last_backup': None},                  # never backed up
    ]
    return {'updated_at': now() - 1800, 'node': 'pmx01', 'guests': guests}


# ─── v3.2.x: Alerts inbox ───────────────────────────────────────────────────

def build_alerts() -> dict:
    """v3.2.x alerts inbox — events the operator must act on, with mutable
    ack/resolve state. Shape mirrors _alert_record. Event names are from
    WEBHOOK_EVENTS; severities follow _ALERT_RULES."""
    name_of = {d['id']: d['name'] for d in FAKE_DEVICES}
    # (event, severity, device_id, title, payload, ack_by, resolved_by)
    specs = [
        ('smart_failure',      'high',     'tnas',  'SMART failure on /dev/sdc (truenas.lab)',
         {'device_id': 'tnas', 'device_name': 'truenas.lab'}, None, None),
        ('metric_warning',     'medium',   'tnas',  'Disk sdc busy WARNING on truenas.lab: 94%',
         {'device_id': 'tnas', 'device_name': 'truenas.lab', 'metric': 'diskio', 'kind': 'diskio',
          'target': 'sdc', 'value': 94.0, 'threshold': 85.0, 'level': 'warning'}, None, None),
        ('metric_warning',     'medium',   'tnas',  'Drive /dev/sdb WARNING on truenas.lab: 47°C',
         {'device_id': 'tnas', 'device_name': 'truenas.lab', 'metric': 'drivetemp', 'kind': 'drivetemp',
          'target': _demo_serial('tnas', '/dev/sdb'), 'serial': _demo_serial('tnas', '/dev/sdb'),
          'disk': '/dev/sdb', 'value': 47.0, 'threshold': 45.0, 'level': 'warning'}, None, None),
        ('device_offline',     'critical', 'jf01',  'jellyfin.lab went offline',
         {'device_id': 'jf01', 'device_name': 'jellyfin.lab'}, None, None),
        ('service_down',       'high',     'jf01',  'jellyfin.service is down on jellyfin.lab',
         {'device_id': 'jf01', 'device_name': 'jellyfin.lab', 'unit': 'jellyfin.service'}, 'alice', None),
        ('metric_critical',    'critical', 'nc01',  'Memory at 96% on nextcloud.lab',
         {'device_id': 'nc01', 'device_name': 'nextcloud.lab', 'metric': 'memory', 'value': 96}, None, None),
        ('metric_warning',     'medium',   'pmx01', 'Disk at 84% on proxmox.lab',
         {'device_id': 'pmx01', 'device_name': 'proxmox.lab', 'metric': 'disk', 'value': 84, 'level': 'warning'}, None, None),
        ('cve_found',          'critical', 'nc01',  '1 critical CVE on nextcloud.lab',
         {'device_id': 'nc01', 'device_name': 'nextcloud.lab', 'cve_id': 'CVE-2024-23456', 'severity': 'critical', 'critical': 1}, None, None),
        ('tls_expiry',         'high',     None,    'TLS cert for apps.lab expires in 12 days',
         {'host': 'apps.lab', 'days': 12, 'severity': 'high'}, None, None),
        ('patch_alert',        'medium',   'pmx01', '23 pending updates on proxmox.lab',
         {'device_id': 'pmx01', 'device_name': 'proxmox.lab', 'upgradable': 23}, None, None),
        ('drift_detected',     'medium',   'fw01',  'Config drift: /etc/ssh/sshd_config on opnsense.lab',
         {'device_id': 'fw01', 'device_name': 'opnsense.lab', 'path': '/etc/ssh/sshd_config'}, None, None),
        ('brute_force_detected','high',    'fw01',  'Brute-force SSH attempts on opnsense.lab',
         {'device_id': 'fw01', 'device_name': 'opnsense.lab', 'source_ip': '198.51.100.23', 'count': 142}, 'bob', None),
        ('backup_stale',       'medium',   'gt01',  'Backup older than threshold on gitea.lab',
         {'device_id': 'gt01', 'device_name': 'gitea.lab', 'label': 'gitea-dump', 'age_hours': 52}, None, None),
        ('container_restarting','medium',  'nc01',  'nextcloud-cache restart count climbing',
         {'device_id': 'nc01', 'device_name': 'nextcloud.lab', 'container': 'nextcloud-cache', 'count': 6}, None, None),
        ('kernel_outdated',    'medium',   'pmx01', 'A newer kernel is installed on proxmox.lab — reboot pending',
         {'device_id': 'pmx01', 'device_name': 'proxmox.lab'}, None, None),
        # Resolved examples so the inbox shows the closed state too.
        ('device_offline',     'critical', 'pi1',   'pihole.lab went offline',
         {'device_id': 'pi1', 'device_name': 'pihole.lab'}, 'alice', 'auto'),
        ('service_down',       'high',     'ng01',  'nginx.service was down on nginx.lab',
         {'device_id': 'ng01', 'device_name': 'nginx.lab', 'unit': 'nginx.service'}, 'bob', 'bob'),
        # #56: a failed unit whose alert was resolved by hand while the host still reports it (nc01 lists it in
        # its sysinfo), so the Problems page shows "Resolved, still failing" next to the open and the cleared ones.
        ('failed_unit',        'medium',   'nc01',  'backup-nightly.service failed on nextcloud.lab',
         {'device_id': 'nc01', 'device_name': 'nextcloud.lab', 'unit': 'backup-nightly.service',
          'units': ['backup-nightly.service'], 'new_count': 1}, 'alice', 'alice'),
        # v7.3.0: Threat Intel's own health, closed again, so the inbox shows what
        # an edge-feed alert looks like and the recover that clears it.
        ('edge_feed_down',     'medium',   None,
         'Edge feed down: Cloudflare firewall events — the token was refused',
         {'label': 'Cloudflare firewall events',
          'detail': 'the token was refused: Authentication error'}, 'alice', 'auto'),
        # 7.4.9: a container that is up and fails its own health check. Appended last so the ids of the
        # alerts above (derived from their position) stay the same.
        ('business_service_down', 'critical', None, 'Business service down: Public website',
         {'service_id': 'bs_' + _stable_id('business_service', 'Public website', length=10), 'service_name': 'Public website',
          'name': 'Public website', 'state': 'critical', 'parts': 3, 'parts_ok': 2,
          'detail': 'Public site — nginx.lab (down)', 'host_ids': ['ng01']}, None, None),
        ('business_service_down', 'medium', None, 'Business service degraded: Smart home',
         {'service_id': 'bs_' + _stable_id('business_service', 'Smart home', length=10), 'service_name': 'Smart home',
          'name': 'Smart home', 'state': 'warning', 'parts': 3, 'parts_ok': 2,
          'detail': 'zwave-js on home-assistant.lab (unhealthy)', 'host_ids': ['ha01']}, None, None),
        ('container_unhealthy', 'high',    'ha01',  'Container unhealthy on home-assistant.lab: zwave-js',
         {'device_id': 'ha01', 'device_name': 'home-assistant.lab', 'container': 'zwave-js',
          'image': 'zwavejs/zwave-js-ui', 'runtime': 'docker',
          'output': "wget: can't connect to remote host (127.0.0.1): Connection refused"}, None, None),
        # 8.0.0: what the Traffic watch list raises, in the payload traffic_handlers._raise sends (appended last so the ids above stay the same)
        ('traffic_watch', 'medium', 'gt01', 'Watched Connection',
         {'device_id': 'gt01', 'device_name': 'gitea.lab', 'name': 'gitea.lab', 'ip': '185.220.101.45', 'port': 9001, 'process': 'kworker-net',
          'detail': 'Outbound connection on port 9001, matches the watch list entry address 185.220.101.45 (A Tor relay)', 'label': 'A Tor relay'}, None, None),
        ('traffic_watch', 'medium', 'pmx01', 'Watched Connection',
         {'device_id': 'pmx01', 'device_name': 'proxmox.lab', 'name': 'proxmox.lab', 'ip': '10.0.0.1', 'port': 23, 'process': 'telnet',
          'detail': 'Outbound connection on port 23 (telnet), matches the watch list entry port 23 (Telnet is not used on this network)',
          'label': 'Telnet is not used on this network'}, 'alice', None),
    ]
    specs += _demo_detection_alert_specs()      # 8.0.0: last, so the ids of the alerts above (derived from their position) stay the same
    specs += _demo_second_half_alert_specs()    # 8.0.2: after those, for the same reason
    specs += _demo_ai_hunt_alert_specs()        # 8.0.4: and these after those
    alerts = []
    for i, spec in enumerate(specs):
        event, sev, dev_id, title, payload, ack_by, resolved_by = spec[:7]
        rng = _seeded_random('alert', i, event)
        drawn = rng.randint(600, 86400 * 4)
        ts = now() - (spec[7] if len(spec) > 7 else drawn)            # an eighth element is how many seconds ago it was raised
        rec = {
            'id':              'a-' + _stable_hex('alert', i, event),
            'ts':              ts,
            'event':           event,
            'severity':        sev,
            'title':           title,
            'device_id':       dev_id,
            'device_name':     name_of.get(dev_id, '') if dev_id else (payload.get('host') or ''),
            'payload':         payload,
            'source':          'internal',
            'acknowledged_by': ack_by,
            'acknowledged_at': (ts + rng.randint(120, 3600)) if ack_by else None,
            'resolved_by':     resolved_by,
            'resolved_at':     (ts + rng.randint(3600, 7200)) if resolved_by else None,
        }
        # 7.4.9: two open alerts are somebody's, so the inbox shows the assignee badge and the filter has a hit.
        _taker = {('metric_critical', 'nc01'): ('alice', 'bob'),
                  ('container_unhealthy', 'ha01'): ('bob', 'alice')}.get((event, dev_id))
        if _taker and not resolved_by:
            rec['assigned_to'], rec['assigned_by'] = _taker
            rec['assigned_at'] = ts + rng.randint(300, 1800)
        alerts.append(rec)
    # Newest-first, like the live store tends to present.
    alerts.sort(key=lambda a: a['ts'], reverse=True)
    return {'alerts': alerts}


# ─── v2.2.4: Fleet event log ────────────────────────────────────────────────

def build_fleet_events() -> dict:
    """v2.2.4 — immutable fleet event history feeding the Home activity feed.
    Event names MUST be in the JS FLEET_EVENTS set or they won't render.
    Shape mirrors _record_fleet_event: {events: [{ts, event, payload}]}.

    8.0.0: the events a Detections sweep raised are the last ones, one for each finding of build_detections, at the time it was raised."""
    events = _fleet_event_rows()
    for dev_id, (name, found) in _demo_findings().items():
        for f in found[:_DETECTION_SHOWN]:
            payload = {'device_id': dev_id, 'device_name': name, 'name': name, 'severity': f['severity'], 'detail': f['detail']}
            if f.get('port'):
                payload['port'] = f['port']
            events.append({'ts': _demo_detection_at(f), 'event': 'detection_found', 'payload': payload})
    events.append(_demo_persistence_feed_event())        # 8.0.2: a new startup entry on the Windows host
    events.append(_demo_logon_feed_event())              # 8.0.2: the burst of failed logons that the rule on the Windows event log matched
    events.sort(key=lambda e: e['ts'])
    return {'events': events}


def _fleet_event_rows() -> list:
    """The demo's fleet events other than the ones Detections raised: the rotating cast, and the events the Detections rules read."""
    name_of = {d['id']: d['name'] for d in FAKE_DEVICES}
    # A rotating cast of plausible events over the last few days.
    templates = [
        ('metric_warning',  'pmx01', {'metric': 'disk',   'level': 'warning'}),
        ('metric_warning',  'nc01',  {'metric': 'memory', 'level': 'warning'}),
        ('metric_critical', 'nc01',  {'metric': 'memory', 'level': 'critical'}),
        ('metric_recovered','nc01',  {'metric': 'memory'}),
        ('service_down',    'jf01',  {'unit': 'jellyfin.service'}),
        ('service_up',      'jf01',  {'unit': 'jellyfin.service'}),
        ('device_offline',  'pi1',   {}),
        ('device_online',   'pi1',   {}),
        ('command_executed','gt01',  {'action': 'exec'}),
        ('command_queued',  'tnas',  {'action': 'exec'}),
        ('patch_alert',     'pmx01', {'upgradable': 23}),
        ('cve_found',       'nc01',  {'cve_id': 'CVE-2024-23456', 'severity': 'critical'}),
        ('drift_detected',  'fw01',  {'path': '/etc/ssh/sshd_config'}),
        ('tls_expiry',      None,    {'host': 'apps.lab', 'severity': 'warning'}),
        ('reboot_required', 'pmx01', {}),
        ('image_update_available', 'ng01', {'name': 'nginx'}),
        ('image_updated',   'ng01',  {'name': 'nginx'}),
        ('container_stopped','nc01', {'container': 'nextcloud-cache'}),
        ('brute_force_detected', 'fw01', {'source_ip': '198.51.100.23', 'count': 142}),
        ('ssh_key_added',   'gt01',  {'user': 'git'}),
        ('snmp_unreachable','sw02',  {}),
        ('snmp_recover',    'sw02',  {}),
        ('backup_stale',    'gt01',  {'unit': 'gitea-dump'}),
        ('smart_failure',   'tnas',  {'path': '/dev/sdc'}),
        ('edge_feed_down',  None,    {'label': 'Cloudflare firewall events',
                                     'detail': 'the token was refused: Authentication error'}),
        ('edge_feed_recovered', None, {'label': 'Cloudflare firewall events'}),
        ('ip_reported',     None,    {'detail': '3 addresses reported to AbuseIPDB and SniffCat: '
                                     '192.0.2.40, 192.0.2.42, 198.51.100.110'}),
        ('kernel_outdated', 'pmx01', {}),
        ('health_degraded', 'nc01',  {'severity': 'warning'}),
        ('health_recovered','nc01',  {}),
        ('container_unhealthy', 'ha01', {'container': 'zwave-js'}),   # 7.4.9, last so the others keep their times
        ('traffic_watch', 'gt01', {'ip': '185.220.101.45', 'port': 9001, 'process': 'kworker-net', 'label': 'A Tor relay',
                                   'detail': 'Outbound connection on port 9001, matches the watch list entry address 185.220.101.45 (A Tor relay)'}),   # 8.0.0
        # 8.0.0: what the Detections rules read, in the order of the story the traffic rows tell. gt01: a new SSH key and then, ten minutes later, a first call to a Tor relay. nc01: a port
        # nobody asked for. pmx01: a burst of failed logins and then a first login from the same address. `_ago` is how many seconds ago it happened; the payloads hold only the keys
        # _record_fleet_event keeps.
        ('ssh_key_added', 'gt01', {'user': 'git', '_ago': 110 * 60}),
        ('new_port_detected', 'nc01', {'proto': 'tcp', 'port': 8081, '_ago': 3 * 3600}),
        ('brute_force_detected', 'pmx01', {'source_ip': '20.52.131.9', 'count': 187, 'unit': 'sshd', '_ago': 40 * 60}),
        ('login_new_source', 'pmx01', {'source': '20.52.131.9', 'user': 'root', '_ago': 12 * 60}),
    ]
    events = []
    for i, (event, dev_id, extra) in enumerate(templates):
        rng = _seeded_random('fleetev', i, event)
        drawn = rng.randint(300, 86400 * 4)
        payload = dict(extra)
        ts = now() - payload.pop('_ago', drawn)
        if dev_id:
            payload['device_id'] = dev_id
            payload['device_name'] = name_of.get(dev_id, dev_id)
        events.append({'ts': ts, 'event': event, 'payload': payload})
    events.sort(key=lambda e: e['ts'])
    return events


# ─── v2.2.0: Config drift state ─────────────────────────────────────────────

def build_software_policy() -> dict:
    """The fleet software policy → software_policy.json.

    v7.0.2: the rules were written into config.json under a `software_policy`
    key that no reader looks at. `_software_policy()` loads SOFTWARE_POLICY_FILE
    and `handle_software_policy` POSTs `{'rules': [...], 'updated_at': ts}` back
    into it — so the page reported "0 rules · 4 violations", showing findings
    with nothing on the page that could have produced them.

    Rule shape is what handle_software_policy stores after validation: id, type
    (banned | required | min_version), package, note, plus `version` for
    min_version and an optional `tags` scope. Kept in step with
    build_software_violations() — every seeded violation names a rule here.
    """
    return {'rules': [
        {'id': 'required:fail2ban', 'type': 'required', 'package': 'fail2ban',
         'note': 'Brute-force protection is mandatory on anything internet-facing.'},
        {'id': 'banned:telnetd', 'type': 'banned', 'package': 'telnetd',
         'note': 'Cleartext remote shell — never on this fleet.'},
        {'id': 'min_version:openssl', 'type': 'min_version', 'package': 'openssl',
         'version': '3.0.2',
         'note': 'Below 3.0.2 misses the CVE-2022-0778 fix.'},
        {'id': 'required:unattended-upgrades', 'type': 'required',
         'package': 'unattended-upgrades', 'tags': ['prod'],
         'note': 'Production hosts patch themselves between maintenance windows.'},
        # 8.0.2: rules for the applications of the two workstations. An application is found by its name in any case and a version is read by the number it starts with, so
        # the Windows host, which has both programs, is in breach of both and the Mac, whose Chrome is current and which has no AnyDesk, of neither.
        {'id': 'banned:AnyDesk', 'type': 'banned', 'package': 'AnyDesk',
         'note': 'Remote support goes through the gateway, not through a program each person installs.'},
        {'id': 'min_version:Google Chrome', 'type': 'min_version', 'package': 'Google Chrome',
         'version': '131.0',
         'note': 'Older releases of the browser no longer get security fixes.'},
    ], 'updated_at': now() - 86400 * 12}


def _demo_app_policy_findings(dev, rows, manager, rules) -> list:
    """What the policy finds in the list of a Windows host or of a Mac, as `_eval_software_policy` files it for an application list: an application is found by its name in
    lower case, a version is read by the number it starts with (software_inventory.compare_versions), the highest of two rows of a name is the one judged, and a `required`
    rule with no tags is not judged on such a host (it was written for the packages of a distribution). tests/test_demo_seed_coverage.py runs the real function over the
    same list and holds this to what it files."""
    inventory, _scanner = _inventory_engine()
    held = {}
    for row in rows:
        key = inventory.name_key(row)
        version = str(row.get('version') or '')
        if key not in held or inventory.compare_versions(version, held[key]) > 0:
            held[key] = version
    tags = {str(t) for t in dev.get('tags') or []}
    out = []
    for rule in rules:
        package = str(rule.get('package') or '').strip()
        kind = rule.get('type')
        rule_tags = {str(t) for t in rule.get('tags') or []}
        if not package or kind not in ('banned', 'required', 'min_version') or (rule_tags and not (rule_tags & tags)):
            continue
        if kind == 'required' and not rule_tags:
            continue
        found = held.get(package.casefold())
        rule_id = rule.get('id') or f'{kind}:{package}'
        note = str(rule.get('note') or '')[:200]
        if kind == 'banned' and found is not None:
            out.append({'rule_id': rule_id, 'type': kind, 'package': package, 'expected': 'not installed', 'found': found or 'installed',
                        'detail': f'banned package {package} is installed', 'note': note})
        elif kind == 'required' and found is None:
            out.append({'rule_id': rule_id, 'type': kind, 'package': package, 'expected': 'installed', 'found': 'missing',
                        'detail': f'required package {package} is missing', 'note': note})
        elif kind == 'min_version' and found is not None:
            want = str(rule.get('version') or '')
            if want and inventory.compare_versions(found, want) < 0:
                out.append({'rule_id': rule_id, 'type': kind, 'package': package, 'expected': f'>= {want}', 'found': found or '?',
                            'detail': f'{package} {found or "?"} is below minimum {want}', 'note': note})
    return out


def build_software_violations() -> dict:
    """v3.11.0 — evaluated software-policy violations (Software Policy page table),
    matching the rules seeded in build_config().

    8.0.2: the Windows host is judged by the rules of build_software_policy over its own list, and the row carries the
    `manager` the ingest puts on the row of such a host (the page offers no install or remove button for it)."""
    out = {
        'ng01': {'name': 'nginx.lab', 'checked_at': now() - 3600, 'violations': [
            {'type': 'min_version', 'package': 'openssl',
             'expected': '>= 3.0.2', 'found': '1.1.1n'},
            {'type': 'required', 'package': 'fail2ban',
             'expected': 'installed', 'found': 'missing'},
        ]},
        'jf01': {'name': 'jellyfin.lab', 'checked_at': now() - 7200, 'violations': [
            {'type': 'banned', 'package': 'telnetd',
             'expected': 'not installed', 'found': '0.17-41'},
        ]},
        'gt01': {'name': 'gitea.lab', 'checked_at': now() - 5400, 'violations': [
            {'type': 'required', 'package': 'unattended-upgrades',
             'expected': 'installed', 'found': 'missing'},
        ]},
    }
    rules = build_software_policy()['rules']
    for dev in FAKE_DEVICES:
        manager = _demo_inventory_manager(dev['id'])
        if dev['agentless'] or not manager:
            continue
        found = _demo_app_policy_findings(dev, _demo_app_rows(manager), manager, rules)
        if found:
            out[dev['id']] = {'name': dev['name'], 'checked_at': _demo_packages_collected_at(dev['id']), 'violations': found, 'manager': manager}
    return out


def build_drift() -> dict:
    """v2.2.0 — file-integrity / config-drift state per device. Keyed by device
    id. Shape mirrors _ingest_drift_report's stored record. A file is "drifted"
    when current_hash != baseline_hash (and exists, not dormant). We seed a
    couple of drifted files plus clean baselines."""
    def _h(*k):
        return hashlib.sha256(('drift|' + repr(k)).encode()).hexdigest()

    # (dev_id, [(path, baseline_size, drifted?), ...])
    plan = {
        'fw01': [('/etc/ssh/sshd_config', 3180, True),     # drifted
                 ('/etc/nftables.conf',   1420, False)],
        'ng01': [('/etc/nginx/nginx.conf', 2710, True),    # drifted
                 ('/etc/ssh/sshd_config',  3201, False)],
        'pmx01':[('/etc/ssh/sshd_config',  3201, False),
                 ('/etc/pve/datacenter.cfg', 540, False)],
        'gt01': [('/etc/ssh/sshd_config',  3201, False)],
        'nc01': [('/etc/ssh/sshd_config',  3201, False),
                 ('/etc/apache2/apache2.conf', 7180, False)],
    }
    out = {}
    for dev_id, files in plan.items():
        rng = _seeded_random('drift', dev_id)
        frec = {}
        for path, size, drifted in files:
            baseline_hash = _h(dev_id, path, 'baseline')
            set_at = now() - 86400 * rng.randint(30, 120)
            if drifted:
                current_hash = _h(dev_id, path, 'current')
                cur_size = size + rng.randint(8, 40)
                changed_at = now() - rng.randint(3600, 86400 * 3)
                history = [{'ts': changed_at, 'hash': current_hash,
                            'size': cur_size, 'exists': True}]
                drift_count = 1
            else:
                current_hash = baseline_hash
                cur_size = size
                changed_at = set_at
                history = []
                drift_count = 0
            frec[path] = {
                'current_hash':    current_hash,
                'current_size':    cur_size,
                'current_mtime':   changed_at,
                'baseline_hash':   baseline_hash,
                'baseline_size':   size,
                'baseline_set_at': set_at,
                'baseline_set_by': 'agent',
                'first_seen':      set_at,
                'last_check':      now() - rng.randint(60, 3600),
                'drift_count':     drift_count,
                'exists':          True,
                'history':         history,
            }
        out[dev_id] = {'files': frec}

    # v7.4.1 (#39): a folder watch on ng01 (the Web servers profile lists
    # /etc/nginx/conf.d/). Shapes mirror _ingest_drift_report: a file the folder listed
    # when the watch began is an ordinary baseline with `via`; one that arrived later has
    # no baseline hash, `added`, and drift_count 1.
    folder = '/etc/nginx/conf.d/'
    rng = _seeded_random('drift', 'ng01', 'folder')
    began = now() - 86400 * rng.randint(20, 60)
    seen_hash = _h('ng01', folder + 'default.conf')
    new_hash = _h('ng01', folder + 'extra.conf')
    arrived = now() - rng.randint(3600, 86400 * 2)
    out['ng01']['files'][folder + 'default.conf'] = {
        'current_hash': seen_hash, 'current_size': 912, 'current_mtime': began,
        'baseline_hash': seen_hash, 'baseline_size': 912, 'baseline_set_at': began,
        'baseline_set_by': 'agent', 'first_seen': began,
        'last_check': now() - rng.randint(60, 3600), 'drift_count': 0, 'exists': True,
        'ever_present': True, 'via': folder, 'history': [],
    }
    out['ng01']['files'][folder + 'extra.conf'] = {
        'current_hash': new_hash, 'current_size': 388, 'current_mtime': arrived,
        'baseline_hash': None, 'baseline_size': None, 'baseline_set_at': arrived,
        'baseline_set_by': 'agent', 'first_seen': arrived,
        'last_check': now() - rng.randint(60, 3600), 'drift_count': 1, 'exists': True,
        'ever_present': True, 'added': True, 'via': folder, 'prior_hash': new_hash,
        'history': [{'ts': arrived, 'hash': new_hash, 'size': 388, 'exists': True}],
    }
    out['ng01']['patterns'] = {folder: {'since': began, 'last': now() - 600, 'count': 2,
                                        'truncated': False}}
    return out


# ─── v3.4.1: Fleet health history ───────────────────────────────────────────

def build_health_history() -> dict:
    """v3.4.1 — 30 days of fleet + per-device health-score trend. Shape mirrors
    _sample_fleet_health's store: {fleet:[{date,ts,score,grade}],
    devices:{id:[{date,ts,score}]}}."""
    def grade(score):
        if score >= 90: return 'A'
        if score >= 80: return 'B'
        if score >= 70: return 'C'
        if score >= 60: return 'D'
        return 'F'
    DAY = 86400
    n = 30
    fleet_rng = _seeded_random('health', 'fleet')
    fleet = []
    for i in range(n):
        ts = now() - (n - 1 - i) * DAY
        # Gentle dip mid-window (an incident), recovering toward the end.
        base = 86 - 10 * (1 if 10 <= i <= 16 else 0)
        score = int(max(55, min(98, base + fleet_rng.gauss(0, 3))))
        fleet.append({'date': datetime.date.fromtimestamp(ts).isoformat(),
                      'ts': ts, 'score': score, 'grade': grade(score)})
    devices = {}
    for dev_id in _monitored_agented_ids():
        rng = _seeded_random('health', dev_id)
        baseline = rng.randint(68, 95)
        series = []
        for i in range(n):
            ts = now() - (n - 1 - i) * DAY
            score = int(max(40, min(100, baseline + rng.gauss(0, 4))))
            series.append({'date': datetime.date.fromtimestamp(ts).isoformat(),
                           'ts': ts, 'score': score})
        devices[dev_id] = series
    return {'fleet': fleet, 'devices': devices}


# ─── v3.7.0: Maker-checker pending confirmations ────────────────────────────

def build_confirmations() -> dict:
    """v3.7.0 — maker-checker confirmation queue. Shape mirrors
    _create_confirmation. A few pending (awaiting a second admin) plus a couple
    already decided. requested_by is an admin so the approve flow demos (a
    different admin must approve — self-approval is blocked)."""
    specs = [
        # (action, device_id, params, requested_by, status, decided_by, age_s)
        ('exec_command', 'pmx01', {'command': 'apt full-upgrade -y'},          'alice', 'pending',  None,    1800),
        ('reboot',       'nc01',  {},                                          'bob',   'pending',  None,    3600),
        ('exec_command', 'tnas',  {'command': 'zpool clear tank'},             'alice', 'pending',  None,    600),
        # 7.4.9: a parked Linux upgrade, which the Approvals page offers a patch preview for (see build_patch_previews)
        ('queue_command', 'gt01', {'command': 'exec:set -e; apt-get -y upgrade', 'kind': 'upgrade'}, 'bob', 'pending', None, 900),
        ('exec_command', 'gt01',  {'command': 'docker compose pull && docker compose up -d'}, 'bob', 'approved', 'alice', 86400),
        ('exec_command', 'fw01',  {'command': 'rm -rf /tmp/old-rules'},        'alice', 'rejected', 'bob',   86400 * 2),
    ]
    confirmations = []
    for i, (action, dev_id, params, req_by, status, decided_by, age) in enumerate(specs):
        requested_at = now() - age
        entry = {
            'id':           'cf_' + _stable_hex('confirm', i, action),
            'action':       action,
            'device_id':    dev_id,
            'params':       params,
            'requested_by': req_by,
            'requested_at': requested_at,
            'ai_host':      None,
            'ai_prompt':    None,
            'status':       status,
            'decided_by':   decided_by,
            'decided_at':   (requested_at + 1200) if decided_by else None,
        }
        confirmations.append(entry)
    return {'confirmations': confirmations}


# ════════════════════════════════════════════════════════════════════════════
# Previously-unseeded subsystems (v3.x → v4.7.0) — so the demo shows EVERY
# feature populated, not just the recent ones. Each builder was schema-verified
# against the api.py handler that consumes the file (cited per-builder).
# ════════════════════════════════════════════════════════════════════════════

# ─── Homelab software integrations (v4.7.0) ─────────────────────────────────
# Single source of truth: (type, label, url, status, detail, version, metrics).
# _DEMO_INTEGRATIONS (the instances saved in config.json) and
# build_integrations_state() (last poll results in integrations_state.json) are
# both derived from it, so they stay in lockstep. status ∈ ok/warning/critical
# (integrations.OK/WARN/CRIT); metrics keys match integrations._STATS so
# format_stats() renders the rich-tile chips. A few are warning/critical so the
# dashboard roll-up, worst-first ordering, and integration_down alerts populate.
_DEMO_INTEG_DEFS = [
    # v7.0.2: a lifecycle-capable platform. handle_virt_platforms lists the
    # integrations whose type is in hypervisor.LIFECYCLE (vcenter / vcloud /
    # openshift) and NOTHING else, so with none configured the Virtualization
    # page rendered its header over an empty table. The metric keys are the
    # ones integrations._vcenter returns.
    ('vcenter', 'vCenter — lab cluster', 'https://vcenter.lab', 'ok',
     '3 hosts · 11/14 VMs on', '8.0.3',
     {'hosts': 3, 'hosts_down': 0, 'vms': 14, 'vms_on': 11}),
    ('pihole', 'Pi-hole', 'https://pihole.lab/admin', 'ok',
     'blocking 132,418 domains', '6.0.4',
     {'queries_today': 84213, 'blocked_pct': 18.7, 'domains_blocked': 132418}),
    ('adguard', 'AdGuard Home', 'https://10.0.2.12', 'ok',
     'protection enabled', '0.107.52',
     {'queries': 88210, 'blocked': 15234}),
    ('truenas', 'TrueNAS', 'https://truenas.lab', 'ok',
     '2 pools healthy', '24.04.2',
     {'pools': 2, 'pools_bad': 0, 'alerts_crit': 0}),
    ('unifi', 'UniFi Network', 'https://10.0.0.50:8443', 'ok',
     '5 subsystems ok', '8.4.59',
     {'subsystems': 5, 'subsystems_bad': 0}),
    ('homeassistant', 'Home Assistant', 'https://home-assistant.lab:8123', 'ok',
     '412 entities, 3 unavailable', '2024.6.4',
     {'entities': 412, 'unavailable': 3}),
    ('pbs', 'Proxmox Backup Server', 'https://10.0.1.30:8007', 'ok',
     '2 datastores, fullest 71%', '3.2-7',
     {'datastores': 2, 'fullest_pct': 71}),
    ('jellyfin', 'Jellyfin', 'https://jellyfin.lab:8096', 'ok',
     '2 streaming (1 transcoding)', '10.9.6',
     {'sessions_active': 2, 'transcoding': 1}),
    ('nextcloud', 'Nextcloud', 'https://nextcloud.lab', 'ok',
     '14 users — update available', '30.0.1',
     {'users': 14, 'update_available': True}),
    ('grafana', 'Grafana', 'https://prometheus.lab:3000', 'ok',
     'database ok', '11.1.0',
     {'database_ok': True}),
    ('uptimekuma', 'Uptime Kuma', 'https://status.lab', 'warning',
     '1 of 24 monitors down', '1.23.13',
     {'monitors': 24, 'down': 1}),
    ('npm', 'Nginx Proxy Manager', 'http://10.0.2.20:81', 'warning',
     '1 certificate expires within 14 days', '2.11.3',
     {'proxy_hosts': 12, 'certs_expiring': 1}),
    ('sabnzbd', 'SABnzbd', 'http://10.0.2.30:8081', 'ok',
     '3 in queue, 1.8 GB left', '4.3.2',
     {'queue': 3, 'mb_left': 1840, 'paused': False}),
    ('qbittorrent', 'qBittorrent', 'http://10.0.2.30:8080', 'critical',
     'connection refused', None, {}),
    ('sonarr', 'Sonarr', 'http://10.0.2.30:8989', 'warning',
     '1 health warning', '4.0.9',
     {'health_errors': 0, 'health_warnings': 1}),
    ('radarr', 'Radarr', 'http://10.0.2.30:7878', 'ok',
     'healthy', '5.7.0',
     {'health_errors': 0, 'health_warnings': 0}),
    ('prowlarr', 'Prowlarr', 'http://10.0.2.30:9696', 'warning',
     '2 health errors', '1.21.2',
     {'health_errors': 2, 'health_warnings': 1}),
    ('bazarr', 'Bazarr', 'http://10.0.2.30:6767', 'ok',
     'no issues', '1.4.3',
     {'health_issues': 0}),
    ('overseerr', 'Overseerr', 'https://overseerr.lab', 'ok',
     '5 pending requests', '1.33.2',
     {'pending_requests': 5, 'update_available': False}),
    # v7.4.3 (#46): Prometheus, as a server queried with PromQL and as an exporter's page scraped. The
    # exporter runs on the firewall host, so the host's own card shows its values and their trend.
    ('prometheus', 'Prometheus — lab', 'http://prometheus.lab:9090', 'ok',
     '3 values read', None,
     {'cpu_busy_pct': 23.4, 'mem_free_gb': 11.2, 'targets_down': 0}),
    ('prometheus_exporter', 'node_exporter — opnsense', 'http://10.0.0.1:9100', 'ok',
     '3 values read', None,
     {'mem_active_bytes': 1840291840, 'load1': 0.42, 'root_free_bytes': 41234000000}),    # 8.0.0: the networks that carry remote access. Tailscale and Headscale count the hosts and their keys (a key that ends within 14
    # days is a warning); a Cloudflare tunnel that has lost some of its connections is degraded, and one with none is down.
    ('tailscale', 'Tailscale', 'https://api.tailscale.com', 'warning',
     '14 hosts, 11 online, 2 keys end within 14 days', None,
     {'devices': 14, 'online': 11, 'offline': 3, 'keys_expiring': 2, 'keys_expired': 0, 'updates': 3, 'unapproved': 0}),
    ('headscale', 'Headscale', 'https://headscale.lab', 'ok',
     '6 hosts, 5 online', None,
     {'devices': 6, 'online': 5, 'offline': 1, 'keys_expiring': 0, 'keys_expired': 0, 'updates': 0, 'unapproved': 0}),
    ('cloudflare_tunnel', 'Cloudflare Tunnel', 'https://api.cloudflare.com', 'warning',
     '3 tunnels, 2 healthy, 1 degraded', None,
     {'tunnels': 3, 'healthy': 2, 'degraded': 1, 'down': 0, 'inactive': 0, 'connections': 7}),
]

_DEMO_INTEGRATIONS = [
    {
        'id':         _stable_id('integration', typ, label),
        'type':       typ,
        'label':      label,
        'url':        url,
        'enabled':    True,
        'verify_tls': url.startswith('https://'),
        'username':   '',
        'slug':       '',
        'interval':   0,
        # Placeholder secret — auto-redacted by _scrub_config_secrets; the demo
        # is read-only so it grants nothing and never drives a real poll.
        'secret':     'demo-secret-' + _stable_id('integsecret', typ, length=20),
    }
    for (typ, label, url, status, detail, version, metrics) in _DEMO_INTEG_DEFS
]

# v7.1.0: canned answers for the live reads a page makes against a platform
# (api._demo_snapshot). The demo's hosts do not exist, so without these the
# Virtualization guest list and the DNS blockers' status answered 502. Honoured
# only in read-only demo mode, and only for GETs.
_DEMO_VCENTER_VMS = [
    {'id': f'vm-{n}', 'name': name, 'status': st, 'cpu': cpu, 'mem_mb': mem, 'host': host}
    for n, (name, st, cpu, mem, host) in enumerate([
        ('web-prod-01', 'running', 4, 8192, 'esx01.lab'),
        ('web-prod-02', 'running', 4, 8192, 'esx02.lab'),
        ('db-primary', 'running', 8, 32768, 'esx01.lab'),
        ('db-replica', 'running', 8, 32768, 'esx03.lab'),
        ('k8s-ctrl-01', 'running', 2, 4096, 'esx02.lab'),
        ('k8s-node-01', 'running', 4, 16384, 'esx01.lab'),
        ('k8s-node-02', 'running', 4, 16384, 'esx02.lab'),
        ('k8s-node-03', 'running', 4, 16384, 'esx03.lab'),
        ('build-runner', 'running', 8, 16384, 'esx03.lab'),
        ('mail-gw', 'running', 2, 4096, 'esx02.lab'),
        ('vpn-edge', 'running', 2, 2048, 'esx01.lab'),
        ('legacy-erp', 'stopped', 4, 8192, 'esx03.lab'),
        ('win-jump', 'suspended', 2, 8192, 'esx02.lab'),
        ('test-sandbox', 'stopped', 2, 4096, 'esx01.lab'),
    ], start=101)]
_DEMO_SNAPSHOTS = {
    'vcenter': {'list_vms': _DEMO_VCENTER_VMS,
                'list_snapshots': [
                    {'id': 'snap-1', 'name': 'before-upgrade',
                     'description': 'Taken before the 8.0.3 patch run', 'created': '2026-09-28T21:04:00Z'},
                    {'id': 'snap-2', 'name': 'weekly',
                     'description': 'Scheduled weekly snapshot', 'created': '2026-10-01T02:00:00Z'}]},
    'pihole': {'status': {'blocking': True, 'remaining': 0}},
    'adguard': {'status': {'blocking': True, 'remaining': 0}},
}
for _inst in _DEMO_INTEGRATIONS:
    if _inst['type'] in _DEMO_SNAPSHOTS:
        _inst['demo_snapshot'] = _DEMO_SNAPSHOTS[_inst['type']]

# v7.4.3 (#46): the lines of the two Prometheus instances, the host the exporter runs on, and a threshold on
# one of its values (the memory line is above today's reading, so nothing is firing).
for _inst in _DEMO_INTEGRATIONS:
    if _inst['type'] == 'prometheus':
        _inst['prom_lines'] = (
            'cpu_busy_pct = 100 - avg(rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100\n'
            'mem_free_gb = node_memory_MemAvailable_bytes / 1024 / 1024 / 1024\n'
            'targets_down = count(up == 0) or vector(0)')
    elif _inst['type'] == 'prometheus_exporter':
        _inst['prom_path'] = '/metrics'
        _inst['prom_lines'] = ('mem_active_bytes = node_memory_active_bytes\n'
                               'load1 = node_load1\n'
                               'root_free_bytes = node_filesystem_avail_bytes{mountpoint="/"}')
        _inst['device_id'] = 'fw01'
        _inst['metric_thresholds'] = [{'metric': 'mem_active_bytes', 'op': 'gt', 'value': 3000000000,
                                       'severity': 'high'}]

_DEMO_INTEG_RESULTS = {
    _stable_id('integration', typ, label): (status, detail, metrics, version)
    for (typ, label, url, status, detail, version, metrics) in _DEMO_INTEG_DEFS
}


def build_integrations_state() -> dict:
    """v4.7.0 last integration poll results + short history → integrations_state.json.

    Mirrors what _persist_integration_results writes (api.py ~11968):
    {'latest': {id: result}, 'history': {id: [{ts,status,detail}]}}. Each result
    matches the _poll_one_integration shape (id/type/label/status/detail/checked/
    metrics/version) so handle_integrations_list renders the rich tile chips via
    format_stats. Derived from _DEMO_INTEG_DEFS to stay in lockstep with config."""
    latest, history = {}, {}
    for inst in _DEMO_INTEGRATIONS:
        key = inst['id']
        status, detail, metrics, version = _DEMO_INTEG_RESULTS[key]
        rng = _seeded_random('integ', key)
        checked = now() - rng.randint(20, 280)   # polled within the last ~5 min
        latest[key] = {
            'id': key, 'type': inst['type'], 'label': inst['label'],
            'status': status, 'detail': detail, 'metrics': metrics,
            'version': version, 'checked': checked,
        }
        hist = []
        for i in range(7, -1, -1):               # 8 points, oldest → newest
            ts = checked - i * 300
            st = status if i == 0 else 'ok'       # only the latest reflects a fault
            entry = {'ts': ts, 'status': st, 'detail': detail if i == 0 else 'ok'}
            # v7.4.3 (#46): an instance bound to a host keeps its numbers (the host card draws their
            # trend); the last point is exactly what the tile shows.
            if inst.get('device_id'):
                entry['m'] = {k: (v if i == 0 else round(v * rng.uniform(0.92, 1.08), 3))
                              for k, v in metrics.items() if isinstance(v, (int, float))}
            hist.append(entry)
        history[key] = hist
    return {'latest': latest, 'history': history}


# ─── SNMP poll cache (snmp_data.json) ───────────────────────────────────────
# Schema verified against _snmp_poll_device (api.py:33310) + the snmp_status
# summary the Devices/SNMP-Metrics pages read (api.py:7057). The device record's
# snmp.enabled gate is set in build_devices() (agentless branch). Only the four
# agentless network devices are SNMP-polled.
def build_snmp_data() -> dict:
    """Per-device SNMP poll cache for the agentless switches/APs.

    Keyed by device id; each value mirrors the dict _snmp_poll_device writes:
    sys-group scalars + hrProcessorTable (per-core load) + hrStorageTable
    (memory + filesystems) + vendor MIB block."""
    profiles = {
        'sw01': {'descr': 'Juniper Networks, Inc. ex3400-24t Ethernet Switch, '
                          'kernel JUNOS 21.4R3-S4.9',
                 'oid': '1.3.6.1.4.1.2636.1.1.1.2.82', 'name': 'switch-core',
                 'location': 'HQ Copenhagen / rack A',
                 'mem_total_mb': 2048, 'fs': [('/var', 4096, 38)]},
        'sw02': {'descr': 'USW-Pro-24-PoE, 6.6.55.14934, Linux 3.6.5',
                 'oid': '1.3.6.1.4.1.41112.1.6', 'name': 'switch-rack',
                 'location': 'DC Frankfurt / rack 4',
                 'mem_total_mb': 512, 'fs': [('/persist', 256, 22)]},
        'ap01': {'descr': 'U6-Pro, 6.6.55.14934, Linux 4.4.153',
                 'oid': '1.3.6.1.4.1.41112.1.6', 'name': 'ap-living',
                 'location': 'HQ Copenhagen / living',
                 'mem_total_mb': 512, 'fs': [('/tmp', 128, 31)]},
        'ap02': {'descr': 'U6-Lite, 6.6.55.14934, Linux 4.4.153',
                 'oid': '1.3.6.1.4.1.41112.1.6', 'name': 'ap-office',
                 'location': 'HQ Copenhagen / office',
                 'mem_total_mb': 256, 'fs': [('/tmp', 64, 19)]},
    }
    out = {}
    for dev_id, p in profiles.items():
        rng = _seeded_random('snmp', dev_id)
        uptime_s = rng.randint(86400 * 5, 86400 * 240)
        cores = rng.choice([1, 2, 4])
        processors = [{'index': i + 1, 'load_pct': rng.randint(2, 47)}
                      for i in range(cores)]
        mem_total_kb = p['mem_total_mb'] * 1024
        mem_pct = rng.randint(28, 71)
        mem_used_kb = int(mem_total_kb * mem_pct / 100)
        storage = [{'index': 1, 'descr': 'Physical memory',
                    'size_bytes': mem_total_kb * 1024,
                    'used_bytes': mem_used_kb * 1024, 'used_pct': mem_pct}]
        for fi, (mount, size_mb, used_pct) in enumerate(p['fs'], start=2):
            size_bytes = size_mb * 1024 * 1024
            storage.append({'index': fi, 'descr': mount, 'size_bytes': size_bytes,
                            'used_bytes': int(size_bytes * used_pct / 100),
                            'used_pct': used_pct})
        out[dev_id] = {
            'host': next(d['ip'] for d in FAKE_DEVICES if d['id'] == dev_id),
            'port': 161, 'last_ok': now() - rng.randint(20, 280),
            'last_error': None, 'consecutive_fails': 0,
            'sysDescr': p['descr'], 'sysObjectID': p['oid'],
            'sysUpTime': uptime_s * 100, 'sysContact': 'netops@demo.lab',
            'sysName': p['name'], 'sysLocation': p['location'],
            'processors': processors, 'storage': storage,
            'vendor': {}, 'synology': {},
        }
    return out


def build_speedtest() -> dict:
    """Recent speed-test results for the WAN-facing hosts → speedtest.json.

    Schema verified against _ingest_speedtest (api.py:22587): keyed by dev_id →
    list of {ts, download_mbps, upload_mbps, ping_ms, jitter_ms, server, ok}.
    Newest entry last (the device-drawer Diagnostics card reads the tail)."""
    out = {}
    servers = ['Telia (Copenhagen)', 'init7 (Zurich)', 'Hetzner (Falkenstein)']
    for dev_id in ('fw01', 'ng01'):
        rng = _seeded_random('speedtest', dev_id)
        hist = []
        n = rng.randint(4, 9)
        for i in range(n):
            age_s = (n - 1 - i) * 86400 + rng.randint(60, 3600)
            down = round(rng.uniform(180, 940), 2)
            hist.append({'ts': now() - age_s, 'download_mbps': down,
                         'upload_mbps': round(down * rng.uniform(0.08, 0.55), 2),
                         'ping_ms': round(rng.uniform(3, 28), 2),
                         'jitter_ms': round(rng.uniform(0.3, 4.5), 2),
                         'server': rng.choice(servers), 'ok': True})
        out[dev_id] = hist
    return out


def build_discovery() -> dict:
    """LAN-scan results from the scanning hosts → discovery.json.

    Schema verified against _ingest_netscan (api.py:22607) + handle_discovery
    (api.py:21103): keyed by dev_id → {ts, method, hosts:[{ip, mac, hostname,
    managed}]}. `managed` is precomputed here the way the server does at ingest
    (cross-referencing enrolled IPs) so the unmanaged-hosts rollup is non-empty."""
    known_ips = {d['ip'] for d in FAKE_DEVICES}
    unmanaged_pool = [
        ('10.0.3.21', '02:00:5e:00:03:21', 'hp-laserjet'),
        ('10.0.3.40', '02:00:5e:00:03:40', 'esp-thermostat'),
        ('10.0.3.41', '02:00:5e:00:03:41', 'esp-garage'),
        ('10.0.3.55', '02:00:5e:00:03:55', 'android-pixel'),
        ('10.0.3.70', '02:00:5e:00:03:70', 'shelly-plug'),
        ('10.0.3.88', '02:00:5e:00:03:88', 'roku-livingroom'),
        ('10.0.3.99', '02:00:5e:00:03:99', ''),
        ('10.0.2.110', '02:00:5e:00:02:aa', 'unifi-doorbell'),
    ]
    out = {}
    for dev_id, method in (('fw01', 'arp'), ('pi1', 'nmap-sweep')):
        rng = _seeded_random('discovery', dev_id)
        hosts = []
        for d in FAKE_DEVICES:
            if d['id'] == dev_id:
                continue
            if rng.random() < 0.8:
                hosts.append({'ip': d['ip'], 'mac': d['mac'],
                              'hostname': d['name'], 'managed': True})
        for ip, mac, hostname in rng.sample(unmanaged_pool,
                                             k=rng.randint(3, len(unmanaged_pool))):
            hosts.append({'ip': ip, 'mac': mac, 'hostname': hostname,
                          'managed': ip in known_ips})
        out[dev_id] = {'ts': now() - rng.randint(300, 86400),
                       'method': method, 'hosts': hosts}
    return out


def build_tunnels() -> dict:
    """VPN-style peer tunnels between devices → tunnels.json (Network Map edges).

    Schema verified against handle_tunnels_list/add (api.py:18819) +
    handle_network_map (api.py:18737): {'tun_<hex>': {endpoints:[id_a,id_b]
    (sorted), created_at, created_by}}. Both endpoints reference real devices."""
    pairs = [('fw01', 'pmx01'), ('fw01', 'ng01'), ('ng01', 'nc01')]
    out = {}
    for a, b in pairs:
        endpoints = sorted([a, b])
        tid = 'tun_' + _stable_hex('tunnel', endpoints[0], endpoints[1], nbytes=6)
        out[tid] = {'endpoints': endpoints,
                    'created_at': now() - 86400 * 30, 'created_by': 'alice'}
    return out


def build_satellites() -> dict:
    """Relay satellites → satellites.json (Settings → Satellites + Scans picker).

    Schema verified against handle_satellites_create/list (api.py:27158/27133):
    {sid: {name, token_hash (sha256 hex of the token), created, last_seen,
    last_ip, scanner}}. One plain relay + one scanner-enabled (the Scans page
    targets scanner:true satellites)."""
    out = {}
    defs = [('hq-relay', 'hq-relay', False, 95, '10.0.0.50'),
            ('dc-scanner', 'dc-scanner', True, 240, '10.0.1.99')]
    for key, name, scanner, age, last_ip in defs:
        sid = _stable_hex('satellite', key, nbytes=8)
        token = _stable_id('satellite-token', key, length=32)
        out[sid] = {'name': name,
                    'token_hash': hashlib.sha256(token.encode('utf-8')).hexdigest(),
                    'created': now() - 86400 * 60, 'last_seen': now() - age,
                    'last_ip': last_ip, 'scanner': scanner,
                    # 8.0.0: a satellite says which monitor types it runs on every call (the X-RP-Probes header); the server hands it only those
                    'probe_types': list(_AGENT_PROBE_TYPES)}
    return out


# ─── Security / scan / compliance content ───────────────────────────────────
def build_secret_findings() -> dict:
    """Exposed-secrets findings (redacted, per device) → secret_findings.json.

    Schema verified against _ingest_secret_findings (api.py:17079) + the
    /fleet/secrets reader (api.py:35734): {dev_id: {findings:[{fingerprint,rule,
    path,preview,muted,line}], ts, _seen}}. Values are never stored — only a
    masked preview. Needs config secrets_scan_enabled=True (set in build_config)."""
    catalog = {
        'ng01': [('aws-access-key-id', '/etc/nginx/.env',
                  'AWS_ACCESS_KEY_ID=AKIA****************'),
                 ('generic-api-key', '/opt/app/config/prod.yml',
                  'api_key: "sk_live_****************"')],
        'nc01': [('mysql-uri', '/var/www/nextcloud/config/config.php',
                  "'dbpassword' => '****************'"),
                 ('private-key', '/home/deploy/.ssh/id_rsa',
                  '-----BEGIN RSA PRIVATE KEY----- ****')],
        'gt01': [('github-pat', '/home/git/.netrc',
                  'password ghp_********************************')],
        'jf01': [('generic-secret', '/etc/jellyfin/network.xml',
                  '<ApiKey>****************</ApiKey>')],
        'vw01': [('admin-token', '/opt/vaultwarden/.env',
                  'ADMIN_TOKEN=****************')],
    }
    out = {}
    for dev_id, rows in catalog.items():
        if not any(d['id'] == dev_id for d in FAKE_DEVICES):
            continue
        rng = _seeded_random('secrets', dev_id)
        findings = []
        for rule, path, preview in rows:
            findings.append({
                'fingerprint': _stable_hex('secret', dev_id, rule, path, nbytes=12),
                'rule': rule, 'path': path, 'preview': preview,
                'muted': (dev_id == 'vw01'), 'line': rng.randint(3, 240)})
        out[dev_id] = {'findings': findings,
                       'ts': now() - rng.randint(1800, 6 * 3600),
                       '_seen': sorted(f['fingerprint'] for f in findings)}
    return out


def build_after_hours_hits() -> dict:
    """Off-hours access-watch events (rolling 24h) → after_hours_hits.json.

    Schema verified against _record_after_hours (api.py:4800) + the NA reader
    (api.py:24497): {'hits': [{ts, event, device}]} where `device` is the host
    NAME. Events match the after_hours.events config in build_config."""
    rng = _seeded_random('after_hours', 'fleet')
    seeds = [('fw01', 'recent_login'), ('pmx01', 'recent_login'),
             ('nc01', 'new_port_detected'), ('gt01', 'command_run'),
             ('ng01', 'recent_login'), ('pmx01', 'command_run')]
    name_of = {d['id']: d['name'] for d in FAKE_DEVICES}
    hits = []
    for dev_id, event in seeds:
        ts = now() - rng.randint(1, 22) * 3600 - rng.randint(0, 3000)
        hits.append({'ts': ts, 'event': event, 'device': name_of.get(dev_id, dev_id)})
    hits.sort(key=lambda h: h['ts'])
    return {'hits': hits[-500:]}


def build_scan_targets() -> dict:
    """Ownership-verified non-enrolled scan targets → scan_targets.json.

    Schema verified against the scan-target record + _scan_target_public
    (api.py:27796/27760): {id: {id,target,kind,token,verified,verified_at,
    method,created,actor}}."""
    rows = [('status.lab', 'domain', True, 'dns'),
            ('203.0.113.7', 'ip', True, 'file'),
            ('legacy.lab', 'domain', False, '')]
    out = {}
    for target, kind, verified, method in rows:
        tid = _stable_hex('scan_target', target)
        created = now() - _seeded_random('scan_target', target).randint(3, 40) * 86400
        out[tid] = {'id': tid, 'target': target, 'kind': kind,
                    'token': 'rpscan-' + _stable_id('scan_token', target, length=32),
                    'verified': verified,
                    'verified_at': (created + 3600) if verified else None,
                    'method': method, 'created': created, 'actor': 'alice'}
    return out


def build_scans() -> dict:
    """Authorized vulnerability scans + findings → scans.json.

    Schema verified against the scan record + _scan_public + _scan_sev_counts
    (api.py:27460/27252/27244): {id: {target_device_id,target_name,target,tool,
    profile,intensity,status,runner,satellite_id,created,actor,claimed_by,
    claimed_at,finished_at,findings,error,...}}. Findings carry `severity`."""
    plan = [
        ('ng01', 'nuclei', 'passive', 'quick', 'done',
         [('high', 'tls-version: TLS 1.0 enabled', 'https://10.0.2.20:443'),
          ('medium', 'missing-security-headers: CSP absent', 'https://10.0.2.20/'),
          ('low', 'http-missing-hsts', 'https://10.0.2.20/'),
          ('info', 'http-trace-method', 'https://10.0.2.20/')]),
        ('nc01', 'nikto', 'passive', 'full', 'done',
         [('medium', 'OSVDB-3092: /backup/ may reveal sensitive info',
           'http://10.0.2.60/backup/'),
          ('low', 'X-Frame-Options header not present', 'http://10.0.2.60/')]),
        ('jf01', 'nmap', 'passive', 'quick', 'done',
         [('info', '8096/tcp open  http  Jellyfin', '10.0.2.30:8096'),
          ('info', '22/tcp open  ssh', '10.0.2.30:22')]),
        ('fw01', 'nuclei', 'active', 'full', 'running', []),
        ('gt01', 'nikto', 'passive', 'quick', 'queued', []),
        ('pmx01', 'nuclei', 'passive', 'quick', 'failed', []),
    ]
    name_of = {d['id']: d['name'] for d in FAKE_DEVICES}
    out = {}
    for dev_id, tool, profile, intensity, status, finds in plan:
        sid = _stable_hex('scan', dev_id, tool, profile)
        rng = _seeded_random('scan', sid)
        created = now() - rng.randint(1, 9) * 86400 - rng.randint(0, 3600)
        terminal = status in ('done', 'failed')
        running = status == 'running'
        findings = [{'severity': sev, 'name': nm, 'matched-at': where,
                     'template-id': nm.split(':')[0].strip().lower().replace(' ', '-')}
                    for sev, nm, where in finds]
        out[sid] = {
            'id': sid, 'target_device_id': dev_id,
            'target_name': name_of.get(dev_id, dev_id),
            'target': next((d['ip'] for d in FAKE_DEVICES if d['id'] == dev_id), dev_id),
            'tool': tool, 'profile': profile, 'intensity': intensity,
            'status': status, 'runner': 'satellite', 'satellite_id': '',
            'created': created, 'actor': 'alice',
            'claimed_by': ('dc-scanner' if (terminal or running) else None),
            'claimed_at': (created + 30) if (terminal or running) else None,
            'finished_at': (created + rng.randint(60, 1800)) if terminal else None,
            'findings': findings,
            'error': ('scanner unreachable (demo)' if status == 'failed' else ''),
            'attested': (profile == 'active'), 'window_overridden': False,
        }
    return out


def build_compliance_history() -> dict:
    """CIS/compliance fleet-% daily samples → compliance_history.json.

    Schema verified against _maybe_sample_compliance + handle_compliance_baseline
    (api.py:29415/29394): {'fleet': [{date, ts, score}]}. ~90 daily points
    trending gently upward to today."""
    rng = _seeded_random('compliance_history', 'fleet')
    fleet = []
    base = 71.0
    for d in range(-89, 1):
        ts = now() + d * 86400
        base += rng.uniform(-0.6, 0.9)
        fleet.append({'date': _iso_in_days(d), 'ts': ts,
                      'score': round(max(60.0, min(96.0, base)), 1)})
    return {'fleet': fleet[-180:]}


def build_apikeys() -> dict:
    """API keys → apikeys.json (Settings → API Keys). FAKE placeholder tokens —
    the demo is public + read-only, so they grant nothing real.

    Schema verified against handle_apikeys_create/list (api.py:28198/28154):
    {id: {name,key,user,role,created,active,expires_at}}."""
    rows = [('CI deploy pipeline', 'ci-bot', 'admin', 365, True),
            ('Grafana read-only', 'grafana', 'viewer', None, True),
            ('Claude MCP host', 'mcp', 'mcp', 90, True),
            ('Old laptop (rotate me)', 'ops', 'admin', -5, True)]
    out = {}
    for name, user, role, exp_days, active in rows:
        kid = _stable_hex('apikey', name, nbytes=8)
        created = now() - _seeded_random('apikey', name).randint(20, 300) * 86400
        out[kid] = {'name': name,
                    'key': 'rpk_demo_' + _stable_id('apikey_value', name, length=40),
                    'user': user, 'role': role, 'created': created,
                    'active': active,
                    'expires_at': (now() + exp_days * 86400) if exp_days is not None else None}
    return out


def build_enrollment_tokens() -> dict:
    """The install commands that are still open → enrollment_tokens.json (8.0.2): one command for many hosts, so the list at the foot of the Enroll dialog has a row.

    The row is the one `handle_enroll_token_create` writes, and `handle_enroll_register` has counted seven hosts into: the store is keyed by the SHA-256 of the token (the token is
    never kept), the prefix is the token's first eight characters, `max_uses` is there because it is above one, and `uses` is how many hosts have enrolled with it. There is no
    group, no tags and no address limit, and no tenant (isolation is off in the demo and alice belongs to the default tenant).

    The token itself is thrown away. Everything else of the seeder can be worked out from its source, which is fine for a fake password and would not be for a command that enrols
    hosts, so the part after the prefix comes from `secrets` and nobody holds it: the row lists as an open command and no host can enrol with it. The prefix, which is what a person
    reads in the list, is the same on every run; the key changes with the run."""
    t = now()
    token = _stable_id('enrol-token', 'branch-rollout', length=8) + secrets.token_urlsafe(24)
    return {hashlib.sha256(token.encode()).hexdigest(): {
        'created':       t - 6 * 3600,
        'expires':       t + 86400,
        'actor':         'alice',
        'default_group': '',
        'default_tags':  [],
        'label':         'Branch rollout',
        'prefix':        token[:8],
        'max_uses':      25,
        'uses':          7,
    }}


# ─── Service monitoring / images / stacks / custom scripts / SMART trend ─────
def build_services() -> dict:
    """Current systemd service state per device → services.json.

    Schema verified against handle_services_get + _sanitize_service_entry
    (api.py ~38434/37546): {dev_id: {updated_at, services:[{unit,active,sub,
    since}]}}. Reuses build_device_services' tag map so the watched list and the
    failing jellyfin unit stay consistent."""
    out = {}
    for dev in FAKE_DEVICES:
        if dev['agentless']:
            continue
        rng = _seeded_random('svc', dev['id'])
        unit_states = build_device_services(dev, rng)
        services = []
        for unit, active in sorted(unit_states.items()):
            if active == 'failed':
                sub = 'failed'
            elif unit.endswith('.timer'):
                sub = 'waiting'
            else:
                sub = 'running'
            services.append({'unit': unit, 'active': active, 'sub': sub,
                             'since': now() - rng.randint(3600, 86400 * 21)})
        entry = {'updated_at': now() - rng.randint(20, 240), 'services': services}
        # 7.5.0: a unit that keeps restarting, as process_service_report keeps it: the count systemd gives and the set of units whose
        # count climbed by the operator's limit between two reports. The unit_flapping alert fires from the set and so does the
        # "likely to fail" score. The jellyfin unit is the demo's failing one. No random draw: the others keep their values.
        flapping = [s for s in services if s['unit'] == 'jellyfin.service']
        if flapping:
            flapping[0]['restarts'] = 14
            entry['flapping'] = ['jellyfin.service']
        out[dev['id']] = entry
    return out


def build_service_history() -> dict:
    """Service state transitions per (device,unit) → service_history.json.

    Schema verified against _record_service_transition (api.py ~37569): keyed
    'dev_id:unit' → [{ts, from, to}] (last 100). Seeds a flap history only for
    units build_services left 'failed' so the drawer sparkline has content."""
    out = {}
    for dev_id, entry in build_services().items():
        for s in entry['services']:
            if s['active'] != 'failed':
                continue
            key = f"{dev_id}:{s['unit']}"
            base = now() - 86400 * 4
            out[key] = [
                {'ts': base, 'from': 'active', 'to': 'failed'},
                {'ts': base + 3600, 'from': 'failed', 'to': 'active'},
                {'ts': s['since'] - 60, 'from': 'active', 'to': 'failed'},
            ]
    return out


def build_image_updates() -> dict:
    """Registry-digest cache for container images → image_updates.json.

    Schema verified against _scan_images/_image_update_view (api.py:33520/33667):
    {'images': {ref: {registry, registry_digest, last_checked, last_error}},
    'last_full_scan': ts}. Refs are taken from build_containers' catalogue."""
    refs = ['nginx:1.27', 'jellyfin/jellyfin:latest', 'gitea/gitea:1.22',
            'postgres:16', 'nextcloud:30-apache', 'mariadb:11', 'redis:7',
            'vaultwarden/server:latest', 'homeassistant/home-assistant:stable',
            'eclipse-mosquitto:2', 'zwavejs/zwave-js-ui:latest',
            'pihole/pihole:latest', 'prom/prometheus:latest',
            'grafana/grafana:latest', 'prom/node-exporter:latest']
    images = {}
    for ref in refs:
        rng = _seeded_random('imgupd', ref)
        images[ref] = {'registry': 'registry-1.docker.io',
                       'registry_digest': 'sha256:' + _stable_hex('imgdig', ref, nbytes=32),
                       'last_checked': now() - rng.randint(1800, 86400),
                       'last_error': ''}
    images['jellyfin/jellyfin:latest']['registry_digest'] = ''
    images['jellyfin/jellyfin:latest']['last_error'] = 'HTTPError: 429 Too Many Requests'
    return {'images': images, 'last_full_scan': now() - 3600, 'autoupdate': _demo_image_autoupdate()}


def _demo_image_autoupdate() -> dict:
    """8.0.0: what the automatic image updates have done, so the card shows a history and not an empty table: two updates that went through while the policy was
    on, one that was rolled back because a container kept restarting, one that moved nothing, and what the policy would do now (it is in shadow mode). The
    receipt keys are the ones image_autoupdate_handlers writes; tests/test_v800_seeder_covers_the_features.py holds them to its states and its verification."""
    t = now()
    def receipt(i, dev, dname, dirs, refs, state, ago, mode, detail='', **extra):
        rid = _stable_hex('iau-receipt', i, nbytes=6)
        digests = {r: 'sha256:' + _stable_hex('iau-digest', r, i, nbytes=32) for r in refs}
        row = {'id': rid, 'ts': t - ago, 'device_id': dev, 'device_name': dname, 'dir': dirs, 'refs': refs, 'digests': digests,
               'fingerprint': _stable_hex('iau-fp', dev, dirs, i, nbytes=8), 'command': 'compose:update:' + dirs, 'mode': mode, 'before': {}, 'previous': {},
               'queued_at': (t - ago) if mode == 'on' else 0, 'verify_at': (t - ago + 600) if mode == 'on' else 0, 'state': state, 'detail': detail, 'confirmation_id': ''}
        row.update(extra)
        return row
    receipts = [
        receipt(1, 'nc01', 'nextcloud.lab', '/opt/nextcloud', ['nextcloud:30-apache'], 'ok', 86400 * 6, 'on', 'every container is running and healthy', verified_at=t - 86400 * 6 + 700),
        receipt(2, 'pr01', 'prometheus.lab', '/opt/monitoring/grafana', ['grafana/grafana:latest'], 'ok', 86400 * 5, 'on', 'every container is running and healthy', verified_at=t - 86400 * 5 + 700),
        receipt(3, 'ha01', 'homeassistant.lab', '/opt/homeassistant', ['homeassistant/home-assistant:stable'], 'rolled_back', 86400 * 3, 'on',
                'unhealthy after the update (mosquitto restarted 4 times); rolled back to the previous image', verified_at=t - 86400 * 3 + 700,
                unhealthy_detail='mosquitto restarted 4 times', rollback_queued_at=t - 86400 * 3 + 710, rollback_verify_at=t - 86400 * 3 + 1310),
        receipt(4, 'vw01', 'vaultwarden.lab', '/opt/vaultwarden', ['vaultwarden/server:latest'], 'not_updated', 86400 * 2, 'on', 'the registry digest is the one it already runs', verified_at=t - 86400 * 2 + 700),
        receipt(5, 'nc01', 'nextcloud.lab', '/opt/nextcloud', ['nextcloud:30-apache'], 'shadow', 3600 * 5, 'shadow', 'shadow mode: nothing was queued'),
    ]
    return {'receipts': receipts, 'last_run': {'ts': t - 1200, 'mode': 'shadow', 'made': 1, 'made_ids': ['nc01'],
                                              'held': [{'device': 'pr01', 'device_id': 'pr01', 'dir': '/opt/monitoring/prometheus', 'refs': ['prom/prometheus:latest'],
                                                        'reason': 'no change: the registry digest is the one it runs'}]}}


def build_compose_stacks() -> dict:
    """docker-compose stack definitions → compose_stacks.json.

    Schema verified against handle_compose_stacks_list/get/create (api.py:33858):
    {s-<hex>: {name, device_id, yaml, status, created_by, created_ts,
    last_action, last_action_ts, last_rc, last_output}}."""
    plan = [
        ('nc01', 'nextcloud',
         "services:\n  app:\n    image: nextcloud:30-apache\n"
         "    ports:\n      - 8080:80\n  db:\n    image: mariadb:11\n"),
        ('ha01', 'home-assistant',
         "services:\n  homeassistant:\n    image: homeassistant/home-assistant:stable\n"
         "    network_mode: host\n  mqtt:\n    image: eclipse-mosquitto:2\n"),
        ('pr01', 'monitoring',
         "services:\n  prometheus:\n    image: prom/prometheus:latest\n"
         "  grafana:\n    image: grafana/grafana:latest\n    ports:\n      - 3000:3000\n"),
        ('vw01', 'vaultwarden',
         "services:\n  vaultwarden:\n    image: vaultwarden/server:latest\n"
         "    ports:\n      - 8000:80\n"),
    ]
    out = {}
    for dev_id, name, yaml in plan:
        rng = _seeded_random('compose', dev_id, name)
        sid = 's-' + _stable_hex('compose', dev_id, name)
        last_act_ts = now() - rng.randint(3600, 86400 * 14)
        out[sid] = {'name': name, 'device_id': dev_id, 'yaml': yaml,
                    'status': 'running', 'created_by': 'alice',
                    'created_ts': last_act_ts - rng.randint(86400, 86400 * 60),
                    'last_action': rng.choice(['up', 'redeploy']),
                    'last_action_ts': last_act_ts, 'last_rc': 0,
                    'last_output': 'Container started\nContainer started\n'}
    return out


def build_helm() -> dict:
    """Helm releases per device → helm.json.

    Schema verified against handle_device_helm + _ingest_helm (api.py:21211/22566):
    {dev_id: {releases:[{name,namespace,revision,status,chart,app_version,
    updated}], ts}}. Seeded on pmx01 (stands in for a small k3s host)."""
    rels = [
        {'name': 'traefik', 'namespace': 'kube-system', 'revision': '3',
         'status': 'deployed', 'chart': 'traefik-28.3.0', 'app_version': '3.0.4'},
        {'name': 'cert-manager', 'namespace': 'cert-manager', 'revision': '2',
         'status': 'deployed', 'chart': 'cert-manager-v1.15.1', 'app_version': '1.15.1'},
        {'name': 'prometheus', 'namespace': 'monitoring', 'revision': '5',
         'status': 'deployed', 'chart': 'kube-prometheus-stack-61.3.0',
         'app_version': '0.75.1'},
    ]
    for i, r in enumerate(rels):
        r['updated'] = _iso_in_days(-(7 + i * 9)) + ' 14:0%d:11 +0000 UTC' % i
    return {'pmx01': {'releases': rels, 'ts': now() - 1800}}


def build_gitops_state() -> dict:
    """Last GitOps reconcile status → gitops_state.json.

    Schema verified against handle_gitops_get + _gitops_sync (api.py:37091/37039):
    {last_sync, last_attempt, last_status, last_error, last_summary:{added,
    updated, removed, assignments, skipped, dry}}."""
    ts = now() - 540
    return {'last_sync': ts, 'last_attempt': ts, 'last_status': 'ok',
            'last_error': '',
            'last_summary': {'added': 2, 'updated': 1, 'removed': 0,
                             'assignments': 3, 'skipped': [], 'dry': False}}


def build_custom_scripts() -> dict:
    """Custom-script DEFINITIONS → custom_scripts.json (distinct from scripts.json).

    Schema verified against handle_custom_scripts_list/get/create (api.py:23056):
    {cs_<id>: {id,name,description,body,assigned_devices,timeout,created_at,
    updated_at,created_by}}."""
    plan = [
        ('Check ZFS scrub age',
         'Warn if the last completed scrub on tank is older than 35 days.',
         "#!/bin/sh\nlast=$(zpool status tank | grep -oE 'scrub repaired.*')\n"
         "echo \"$last\"\n[ -n \"$last\" ] || exit 1\n",
         ['tnas', 'bk01']),
        ('Certificate expiry (local)',
         'Fail when any cert under /etc/ssl/private expires within 14 days.',
         "#!/bin/sh\nfor c in /etc/ssl/private/*.pem; do\n"
         "  openssl x509 -checkend 1209600 -noout -in \"$c\" || exit 1\ndone\n",
         ['ng01', 'nc01']),
        ('Docker disk pressure',
         'Alert if /var/lib/docker is over 85% full.',
         "#!/bin/sh\nuse=$(df --output=pcent /var/lib/docker | tail -1 | tr -dc 0-9)\n"
         "echo \"docker fs at ${use}%\"\n[ \"$use\" -lt 85 ]\n",
         ['jf01', 'nc01', 'ha01', 'vw01', 'gt01']),
        ('Backup repo integrity',
         'Run a quick restic snapshot count sanity check.',
         "#!/bin/sh\nn=$(restic snapshots --json 2>/dev/null | grep -c '\"time\"')\n"
         "echo \"$n snapshots\"\n[ \"$n\" -gt 0 ]\n",
         ['bk01']),
        (_DEMO_PLUGIN_NAME,
         'A Nagios plugin: free space on / with its performance data (exit 0 ok, 1 warning, 2 critical).',
         "#!/bin/sh\n/usr/lib/nagios/plugins/check_disk -w 20% -c 10% -p /\n",
         list(_DEMO_PLUGIN_RESULTS)),
    ]
    out = {}
    for i, (name, desc, body, assigned) in enumerate(plan):
        sid = 'cs_' + _stable_id('custom_script', name, length=11)
        created = now() - 86400 * (40 - i * 7)
        out[sid] = {'id': sid, 'name': name, 'description': desc, 'body': body,
                    'assigned_devices': assigned, 'timeout': 30,
                    'created_at': created, 'updated_at': created + 86400,
                    'created_by': 'alice' if i % 2 == 0 else 'bob'}
        if name == _DEMO_PLUGIN_NAME:
            out[sid]['mode'] = 'nagios'     # 7.4.9: read as a plugin
    return out


# 7.4.9: one custom script is read as a Nagios plugin, so the Custom Scripts page, the Checks page and
# /api/metrics have a warning with performance data to show. (rc, free %, used MB) per host.
_DEMO_PLUGIN_NAME = 'Disk free (plugin)'
_DEMO_PLUGIN_RESULTS = {'pmx01': (1, 17, 17988), 'nc01': (0, 52, 9470), 'gt01': (0, 61, 7210)}


def _demo_script_results(dev_id):
    """The stored result of the demo's plugin script on one host: what the heartbeat's ingest would have written."""
    if dev_id not in _DEMO_PLUGIN_RESULTS:
        return {}
    rc, free, used = _DEMO_PLUGIN_RESULTS[dev_id]
    state = {0: 'ok', 1: 'warning'}.get(rc, 'critical')
    word = {0: 'OK', 1: 'WARNING'}.get(rc, 'CRITICAL')
    text = f'DISK {word} - free space: / {100 - free}% used ({free}% free)'
    perf = [{'label': '/', 'value': float(used), 'uom': 'MB', 'warn': '19000', 'crit': '20000',
             'min': 0.0, 'max': 22000.0},
            {'label': 'inodes', 'value': 41.0, 'uom': '%', 'warn': '80', 'crit': '90', 'min': None, 'max': None}]
    ran = now() - _seeded_random(dev_id, 'plugin-ran').randint(20, 240)
    sid = 'cs_' + _stable_id('custom_script', _DEMO_PLUGIN_NAME, length=11)
    return {sid: {'ok': rc == 0, 'state': state, 'mode': 'nagios', 'output': text + ' | ' +
                  ' '.join(f"{p['label']}={int(p['value'])}{p['uom']};{p['warn']};{p['crit']}" for p in perf),
                  'status_text': text, 'perf': perf, 'rc': rc, 'ran_at': ran, 'duration_ms': 38,
                  'prev_ok': True, 'changed_at': ran - 3600 * (3 if rc else 30)}}


# 7.4.9: business services. Their parts are the demo's own hosts, units, containers, monitor and plugin script, so the page
# computes a believable state from the rest of the demo: Public website is down (its homepage monitor cannot reach the site),
# Smart home is degraded (its Z-Wave container is unhealthy), Media and Nextcloud are up, and the service that holds the last
# three is degraded because one of them is.
def _demo_bs_defs():
    unit = lambda d, u: {'kind': 'unit', 'device_id': d, 'unit': u}
    cont = lambda d, n: {'kind': 'container', 'device_id': d, 'name': n}
    host = lambda d: {'kind': 'host', 'device_id': d}
    plugin = 'cs_' + _stable_id('custom_script', _DEMO_PLUGIN_NAME, length=11)
    sid = lambda name: 'bs_' + _stable_id('business_service', name, length=10)
    specs = [
        ('Public website', 'nginx.lab and its homepage monitor', {'type': 'all'},
         [host('ng01'), unit('ng01', 'nginx.service'), {'kind': 'monitor', 'label': 'Public site — nginx.lab'}]),
        ('Media', 'Jellyfin and the host it runs on', {'type': 'all'},
         [host('jf01'), unit('jf01', 'jellyfin.service'), cont('jf01', 'jellyfin')]),
        ('Smart home', 'Home Assistant and its radios', {'type': 'all'},
         [host('ha01'), cont('ha01', 'homeassistant'), cont('ha01', 'zwave-js')]),
        ('Nextcloud', 'Files, their database and the disk-free plugin', {'type': 'all'},
         [host('nc01'), cont('nc01', 'nextcloud'), cont('nc01', 'nextcloud-db'),
          {'kind': 'script', 'device_id': 'nc01', 'script_id': plugin}]),
    ]
    out = {}
    for name, desc, rule, members in specs:
        out[sid(name)] = {'id': sid(name), 'name': name, 'description': desc, 'rule': rule, 'members': members,
                          'created_at': now() - 86400 * 20, 'updated_at': now() - 86400 * 3, 'created_by': 'alice'}
    home = 'Home services'
    out[sid(home)] = {'id': sid(home), 'name': home, 'description': 'The family-facing services: any one of them keeps the house going',
                      'rule': {'type': 'any'},
                      'members': [{'kind': 'service', 'service_id': sid(n)} for n in ('Media', 'Smart home', 'Nextcloud')],
                      'created_at': now() - 86400 * 20, 'updated_at': now() - 86400 * 3, 'created_by': 'alice'}
    return out


def build_scoped_credentials() -> dict:
    """Shared logins that a group or a tag hands to its hosts -> scoped_credentials.json ({'creds': [...]}).

    Metadata only, like the host credentials above: ct and nonce stay empty (the list endpoints never decrypt, only /reveal does). Each one applies to the hosts
    whose group or tags it names, which is what the CMDB dialog's "Shared logins that apply to this host" and the Scoped credentials table on the CMDB page show.
    The ids are `scred_` and sixteen hex digits, the shape the API mints, so a delete of one from the demo goes down the same path."""
    def cred(scope_type, scope_value, label, username, note, days):
        h = hashlib.sha256(('scred|' + repr((scope_type, scope_value, label))).encode()).hexdigest()[:16]
        return {'id': 'scred_' + h, 'scope_type': scope_type, 'scope_value': scope_value, 'label': label, 'username': username,
                'note': note, 'nonce': '', 'ct': '', 'created_by': 'demo', 'created_at': now() - 86400 * days}
    return {'creds': [
        cred('group', 'services', 'Services admin', 'svc-admin', 'one login for every box in the services group', 120),
        cred('tag', 'secrets', 'Vault break-glass', 'breakglass', 'the sealed envelope in the office safe', 90),
        cred('group', 'monitoring', 'Grafana admin', 'admin', 'shared with the on-call team', 45),
    ]}


def build_business_services() -> dict:
    """Business service definitions -> business_services.json ({id: {name, description, rule, members, ...}})."""
    return _demo_bs_defs()


# state of record for each service, as the sweep would have kept it: what the page shows under "since"
_DEMO_BS_STATE = {'Public website': ('critical', 3600 * 3), 'Media': ('ok', 86400 * 6), 'Smart home': ('warning', 3600 * 2),
                  'Nextcloud': ('ok', 86400 * 9), 'Home services': ('warning', 3600 * 2)}


def build_business_service_state() -> dict:
    sid = lambda name: 'bs_' + _stable_id('business_service', name, length=10)
    return {'last_run': now() - 20,
            'services': {sid(n): {'state': st, 'since': now() - age, 'alerted': st, 'pending': None}
                         for n, (st, age) in _DEMO_BS_STATE.items()}}


def build_business_service_history() -> dict:
    """The changes behind those states, so the 30-day figure has something to count."""
    sid = lambda name: 'bs_' + _stable_id('business_service', name, length=10)
    out = {}
    for n, (st, age) in _DEMO_BS_STATE.items():
        rows = [{'ts': now() - 86400 * 20, 'state': 'ok'}]
        if st != 'ok':
            rows.append({'ts': now() - age, 'state': st})
        elif n == 'Media':
            rows += [{'ts': now() - 86400 * 12, 'state': 'critical'}, {'ts': now() - 86400 * 12 + 1500, 'state': 'ok'}]
        out[sid(n)] = rows
    return out


def build_diskio_history() -> dict:
    """Per-disk I/O samples -> diskio_history.json (v7.4.3, #49).

    {dev_id: {disk: [[ts, busy %, read MB/s, write MB/s, IOPS, await ms], ...]}}, one sample a minute
    for the last hour, ending on exactly what the host's sysinfo.disk_io shows (the same rows
    _demo_disk_io draws). A busy disk ramps up to its reading; the quiet ones wander around it."""
    out = {}
    t_end = now()
    n = 60
    for dev_id, disks in _DEMO_DISK_IO.items():
        current = {r['dev']: r for r in _demo_disk_io(dev_id)}
        rec = {}
        for disk, busy in disks:
            last = current[disk]
            rng = _seeded_random('diskiohist', dev_id, disk)
            rows = []
            for i in range(n):
                age = n - 1 - i
                if age == 0:
                    rows.append([t_end, last['busy_pct'], last['read_mbs'], last['write_mbs'],
                                 round(last['riops'] + last['wiops'], 1), last['await_ms']])
                    continue
                if busy >= 80:
                    b = max(2.0, busy - age * 0.9 + rng.uniform(-4, 4))      # climbing toward its reading
                else:
                    b = max(0.5, busy + rng.uniform(-busy * 0.5, busy * 0.5))
                b = round(min(100.0, b), 1)
                scale = b / max(busy, 1)
                rows.append([t_end - age * 60, b, round(last['read_mbs'] * scale, 2),
                             round(last['write_mbs'] * scale, 2),
                             round((last['riops'] + last['wiops']) * scale, 1),
                             round(last['await_ms'] * rng.uniform(0.7, 1.2), 1)])
            rec[disk] = rows
        out[dev_id] = rec
    return out


def build_cputime_history() -> dict:
    """Where the CPU time went -> cputime_history.json (7.4.9): {dev_id: [[ts, user, nice, system, iowait, irq, steal, idle], ...]} in
    percent, a sample every ten minutes for the last eight hours (a system report comes about that often), ending on exactly the
    shares the host's sysinfo shows. A share the host's system does not have (Windows: nice, I/O wait, steal; macOS: interrupts, I/O wait,
    steal) is null in every sample. A host whose I/O wait or steal is high ramps up to it; the others wander around their own."""
    out = {}
    t_end = now()
    n = 48
    order = ('cpu_user', 'cpu_nice', 'cpu_system', 'cpu_iowait', 'cpu_irq', 'cpu_steal', 'cpu_idle')
    for dev_id, dev in build_devices().items():
        si = dev.get('sysinfo') or {}
        if 'cpu_user' not in si:
            continue
        cur = [float(si[k]) if k in si else None for k in order]
        user, nice, system, io, irq, steal, idle = cur
        zero = lambda v: 0.0 if v is None else v
        rng = _seeded_random('cputimehist', dev_id)
        rows = []
        for i in range(n):
            age = n - 1 - i
            if age == 0:
                rows.append([t_end] + cur)
                continue
            k = max(0.0, 1.0 - age * 0.02)
            io_t = None if io is None else max(0.0, io * (k if io >= 10 else 1.0) + rng.uniform(-io * 0.4, io * 0.4))
            st_t = None if steal is None else max(0.0, steal * (k if steal >= 5 else 1.0) + rng.uniform(-steal * 0.4, steal * 0.4))
            base = zero(user) + zero(nice) + zero(system) + zero(irq)
            work = min(max(0.0, base * rng.uniform(0.6, 1.4)), 100.0 - zero(io_t) - zero(st_t))
            share = work / max(base, 0.1)
            u, sy = round(user * share, 1), round(system * share, 1)
            ni = None if nice is None else round(nice * share, 1)
            ir = None if irq is None else round(irq * share, 1)
            io_r = None if io_t is None else round(io_t, 1)
            st_r = None if st_t is None else round(st_t, 1)
            id_r = round(max(0.0, 100.0 - u - sy - zero(ni) - zero(ir) - zero(io_r) - zero(st_r)), 1)
            rows.append([t_end - age * 600, u, ni, sy, io_r, ir, st_r, id_r])
        out[dev_id] = rows
    return out


_DEMO_DEBIAN_LIST = """deb http://deb.debian.org/debian bookworm main non-free-firmware
deb-src http://deb.debian.org/debian bookworm main non-free-firmware
deb http://deb.debian.org/debian-security bookworm-security main non-free-firmware
deb http://deb.debian.org/debian bookworm-updates main non-free-firmware"""
_DEMO_UBUNTU_SOURCES = """Types: deb
URIs: http://archive.ubuntu.com/ubuntu/
Suites: noble noble-updates noble-backports
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: http://security.ubuntu.com/ubuntu/
Suites: noble-security
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg"""
_DEMO_REPO_FILES = {
    # host id -> {path: the file with its comments taken out, as the agent sends it}
    'pmx01': {'/etc/apt/sources.list': _DEMO_DEBIAN_LIST,
              '/etc/apt/sources.list.d/pve-no-subscription.list':
                  'deb [signed-by=/usr/share/keyrings/proxmox-archive-keyring.gpg] http://download.proxmox.com/debian/pve bookworm pve-no-subscription'},
    'tnas': {'/etc/apt/sources.list': _DEMO_DEBIAN_LIST},
    'fw01': {'/etc/apt/sources.list': _DEMO_DEBIAN_LIST},
    'gt01': {'/etc/apt/sources.list': _DEMO_DEBIAN_LIST,
             '/etc/apt/sources.list.d/docker.list':
                 'deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian bookworm stable'},
    'pr01': {'/etc/apt/sources.list': _DEMO_DEBIAN_LIST,
             '/etc/apt/sources.list.d/grafana.list':
                 'deb [signed-by=/etc/apt/keyrings/grafana.gpg] https://apt.grafana.com stable main'},
    'bk01': {'/etc/apt/sources.list': _DEMO_DEBIAN_LIST},
    'ng01': {'/etc/apt/sources.list.d/ubuntu.sources': _DEMO_UBUNTU_SOURCES,
             '/etc/apt/sources.list.d/nginx.list':
                 'deb [signed-by=/usr/share/keyrings/nginx-archive-keyring.gpg] http://nginx.org/packages/ubuntu noble nginx'},
    'jf01': {'/etc/apt/sources.list.d/ubuntu.sources': _DEMO_UBUNTU_SOURCES,
             '/etc/apt/sources.list.d/jellyfin.sources':
                 'Types: deb\nURIs: https://repo.jellyfin.org/ubuntu\nSuites: noble\nComponents: main\nSigned-By: /etc/apt/keyrings/jellyfin.gpg'},
    # one host with an internal mirror that is neither encrypted nor checked, so the demo has a high finding
    'nc01': {'/etc/apt/sources.list.d/ubuntu.sources': _DEMO_UBUNTU_SOURCES,
             '/etc/apt/sources.list.d/lab-mirror.list': 'deb [trusted=yes] http://mirror.lab.local/ubuntu noble main'},
}


def build_repo_inventory() -> dict:
    """The repository definition files of the demo's apt hosts -> repo_inventory.json (7.4.9).

    {dev_id: {ts, hash, files}}, written the way repo_inventory_handlers.repo_inventory_ingest keeps them. Most hosts use their
    distribution's repositories and a vendor's; nc01 also has an internal mirror without signature checking."""
    import hashlib as _h
    out = {}
    for dev_id, files in _DEMO_REPO_FILES.items():
        digest = _h.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()[:24]
        out[dev_id] = {'ts': now() - 600, 'hash': digest, 'files': files}
    return out


# 8.0.0: what the demo's Linux hosts talk to, over one 60 second window: (direction, remote address, service port, program, connections, bytes sent, bytes received).
# The outbound peers are well-known public services, and the inbound clients of nginx are Cloudflare's edge, which is what a homelab behind Cloudflare sees. The
# documentation ranges are not used for public addresses: Python does not count them as public, so they would read as the local network. gt01 holds the two things the
# demo's watch list is there to catch (a connection to a Tor relay under a program name that is not its own) and pmx01 a telnet session. ha01 has no ss (Alpine, iproute2
# not installed), bk01 has not sent a sample yet, and the Windows and macOS hosts are not supported: the four states a host line can be in besides sampling.
_DEMO_TRAFFIC = {
    'ng01': [
        ('in', '104.16.132.229', 443, 'nginx', 23, 4_200_000, 520_000), ('in', '104.18.2.35', 443, 'nginx', 17, 3_100_000, 410_000),
        ('in', '172.67.74.226', 443, 'nginx', 9, 880_000, 120_000), ('in', '162.158.89.17', 443, 'nginx', 4, 150_000, 22_000),
        ('in', '141.101.64.10', 443, 'nginx', 2, 61_000, 9_000), ('in', '10.0.3.10', 443, 'nginx', 2, 640_000, 31_000),
        ('out', '10.0.2.30', 8096, 'nginx', 6, 610_000, 3_900_000), ('out', '10.0.2.60', 443, 'nginx', 5, 98_000, 1_250_000),
        ('out', '10.0.2.40', 3000, 'nginx', 3, 22_000, 340_000), ('out', '10.0.2.70', 80, 'nginx', 2, 6_000, 71_000),
        ('out', '172.65.32.248', 443, 'certbot', 1, 4_300, 12_800),
    ],
    'jf01': [
        ('in', '10.0.2.20', 8096, 'jellyfin', 6, 3_900_000, 610_000), ('in', '10.0.3.10', 8096, 'jellyfin', 2, 28_000_000, 130_000),
        ('in', '10.0.3.20', 8096, 'jellyfin', 1, 5_200_000, 24_000), ('out', '151.101.1.140', 443, 'jellyfin', 3, 14_000, 380_000),
        ('out', '10.0.1.20', 445, '', 2, 4_100, 29_500_000),
    ],
    'gt01': [
        ('in', '10.0.2.20', 3000, 'gitea', 3, 340_000, 22_000), ('in', '10.0.3.10', 22, 'sshd', 1, 180_000, 9_000),
        ('out', '74.125.140.109', 587, 'gitea', 1, 6_400, 2_100), ('out', '140.82.112.3', 443, 'gitea', 2, 41_000, 1_300_000),
        ('out', '185.220.101.45', 9001, 'kworker-net', 2, 2_900_000, 41_000),
    ],
    'nc01': [
        ('in', '10.0.2.20', 443, 'apache2', 5, 1_250_000, 98_000), ('out', '104.26.8.140', 443, 'php-fpm8.3', 2, 9_000, 410_000),
        ('out', '74.125.140.109', 587, 'php-fpm8.3', 1, 21_000, 3_000),
        # what the Detections demo finds on this host: a shell that holds a connection to the Internet, a database that calls an address it never used, and a port nobody
        # asked for (see the events of build_fleet_events) that a stranger is already connected to. The addresses are arbitrary.
        ('out', '35.193.77.120', 4444, 'bash', 1, 3_400, 18_000), ('out', '104.21.64.15', 443, 'mariadbd', 1, 800, 6_000),
        ('in', '52.214.37.66', 8081, 'python3', 2, 3_000, 41_000),
    ],
    'vw01': [
        ('in', '10.0.2.20', 80, 'vaultwarden', 2, 71_000, 6_000), ('out', '104.18.17.184', 443, 'vaultwarden', 1, 2_000, 14_000),
        ('out', '74.125.140.109', 587, 'vaultwarden', 1, 3_900, 800),
    ],
    'pr01': [('in', '10.0.3.10', 9090, 'prometheus', 2, 820_000, 14_000), ('in', '10.0.3.10', 3000, 'grafana', 1, 410_000, 22_000)] + [
        ('out', ip, 9100, 'prometheus', 1, 3_200, 190_000) for ip in ('10.0.1.10', '10.0.1.20', '10.0.0.254', '10.0.2.10', '10.0.2.20', '10.0.2.30',
                                                                       '10.0.2.40', '10.0.2.50', '10.0.2.60', '10.0.2.70', '10.0.2.90', '10.0.3.10')],
    'pmx01': [
        ('in', '10.0.3.10', 8006, 'pveproxy', 3, 1_900_000, 140_000), ('in', '10.0.3.20', 8006, 'pveproxy', 1, 220_000, 18_000),
        ('out', '212.224.123.70', 443, 'apt', 1, 8_000, 2_400_000), ('out', '10.0.1.20', 22, 'ssh', 1, 30_000, 51_000),
        ('out', '10.0.0.1', 23, 'telnet', 1, 1_200, 8_000), ('out', '10.0.2.90', 8007, 'pvedaemon', 2, 18_400_000, 60_000),
    ],
    'tnas': [
        ('in', '10.0.3.10', 445, 'smbd', 2, 5_100_000, 9_800_000), ('in', '10.0.2.30', 445, 'smbd', 2, 29_500_000, 4_100),
        ('in', '10.0.1.10', 2049, '', 3, 2_400_000, 6_700_000), ('out', '206.190.215.14', 443, 'rclone', 4, 61_000_000, 38_000),
        ('out', '10.0.1.99', 9000, 'nc', 1, 500, 120),
    ],
    'fw01': [
        ('in', '10.0.3.10', 443, 'lighttpd', 2, 410_000, 36_000), ('in', '10.0.3.10', 22, 'sshd', 1, 62_000, 4_000),
        ('out', '1.1.1.1', 853, 'unbound', 6, 120_000, 410_000), ('out', '9.9.9.9', 853, 'unbound', 4, 71_000, 260_000),
        ('out', '81.169.160.20', 443, 'pkg', 1, 3_000, 620_000),
    ],
    'pi1': [
        ('in', '10.0.0.254', 53, 'pihole-FTL', 2, 3_100, 1_800), ('in', '10.0.3.20', 80, 'lighttpd', 1, 48_000, 3_000),
        ('out', '1.1.1.1', 853, 'pihole-FTL', 3, 90_000, 240_000), ('out', '1.0.0.1', 853, 'pihole-FTL', 2, 52_000, 133_000),
    ],
}
# Public addresses a host first used this long ago (seconds): past its baseline hour and inside the last day, so they read as new.
_DEMO_TRAFFIC_NEW = {'ng01': {'141.101.64.10': 5 * 3600}, 'gt01': {'185.220.101.45': 100 * 60},
                     'nc01': {'35.193.77.120': 50 * 60, '104.21.64.15': 35 * 60, '52.214.37.66': 100 * 60}}


def _traffic_module():
    """server/cgi-bin/traffic.py, loaded from the checkout the seeder sits in: the demo's rows go through the cleaner and the merger a real report goes through."""
    import importlib.util as _ilu
    spec = _ilu.spec_from_file_location('rp_traffic_demo', _CGI_DIR / 'traffic.py')
    mod = _ilu.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def build_traffic() -> dict:
    """What each Linux host's connections moved -> traffic.json (8.0.0): {dev_id: {first, at, sample, series, seen}}, written the way traffic.ingest keeps them.

    Nine hosts have a sample and a day's chart, ha01 says it cannot read its connections, bk01 has no record yet and the hosts that run no Linux agent have none."""
    T = _traffic_module()
    t = now()
    out = {}
    for dev_id, rows in _DEMO_TRAFFIC.items():
        at = t - _seeded_random('traffic-at', dev_id).randint(8, 50)
        sample = T.clean_sample({'win': 60, 'rows': [{'d': d, 'ip': ip, 'port': port, 'proc': proc, 'n': n, 'tx': tx, 'rx': rx} for d, ip, port, proc, n, tx, rx in rows]}, at)
        rec = T.merge(None, sample, at)
        first = t - 86400 * 9
        rec['first'] = first
        rec['seen'] = {ip: first + 7200 for ip in rec['seen']}
        for ip, ago in _DEMO_TRAFFIC_NEW.get(dev_id, {}).items():
            rec['seen'][ip] = t - ago
        rng = _seeded_random('traffic-series', dev_id)
        tx, rx, conns = sample['tx'] / 60.0, sample['rx'] / 60.0, sample['conns']
        series = []
        for k in range(T.SERIES_MAX):
            ts = at - (T.SERIES_MAX - 1 - k) * T.SERIES_GAP
            day = 0.5 + 0.5 * _math.sin((((ts % 86400) / 3600.0) - 9) / 24.0 * 2 * _math.pi)       # busy in the afternoon, quiet at night
            f = 0.35 + 0.65 * day
            series.append([ts, round(tx * f * (0.8 + 0.4 * rng.random())), round(rx * f * (0.8 + 0.4 * rng.random())), max(1, round(conns * (0.6 + 0.4 * f)))])
        series[-1] = [at, round(tx), round(rx), conns]
        rec['series'] = series
        out[dev_id] = rec
    at = t - 22
    broken = T.merge(None, T.clean_sample({'win': 60, 'rows': [], 'err': 'no-ss'}, at), at)
    broken['first'] = t - 86400 * 9
    out['ha01'] = broken
    return out


_DETECTION_SHOWN = 5       # findings a host shows: detections.MAX_PER_HOST


def _detections_module():
    """server/cgi-bin/detections.py, loaded from the checkout the seeder sits in: the demo's findings are what the rules themselves find over the demo's traffic, events and
    Threat Intel. The module imports `traffic` by name, so the directory is on the path while it loads."""
    import importlib.util as _ilu
    spec = _ilu.spec_from_file_location('rp_detections_demo', _CGI_DIR / 'detections.py')
    mod = _ilu.module_from_spec(spec)
    sys.path.insert(0, str(_CGI_DIR))
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.path.remove(str(_CGI_DIR))
    return mod


def _demo_intel(table) -> dict:
    """{ip: {score, last}} from the Threat Intel table, the way detections_handlers._intel_map reads the store: the reputation score and the last attack on a host here or at the edge."""
    out = {}
    for ip, a in (table.get('attackers') or {}).items():
        score = ((a.get('verdict') or {}).get('score'))
        last = max([x.get('at') for x in (a.get('devices') or {}).values() if isinstance(x.get('at'), int)] or [None], key=lambda v: -1 if v is None else v)
        if score is not None or last is not None:
            out[ip] = {'score': score, 'last': last}
    return out


def _demo_findings() -> dict:
    """{host id: (name, [finding])} that the Detections rules find over the demo's own traffic, events and Threat Intel at the moment of the seed (agented hosts that have a finding)."""
    D, T = _detections_module(), _traffic_module()
    t = now()
    traffic = build_traffic()
    events = {}
    for e in _fleet_event_rows():
        did = (e.get('payload') or {}).get('device_id')
        if e['event'] in D.EVENT_NAMES and did:
            events.setdefault(did, []).append(e)
    intel = _demo_intel(build_ip_intel())
    out = {}
    for d in FAKE_DEVICES:
        if d.get('agentless'):
            continue
        rec = traffic.get(d['id'])
        rows = T.stored_rows(rec['sample']) if rec and not rec['sample'].get('err') else []
        ctx = {'host': {'id': d['id'], 'name': d['name']}, 'now': t, 'rec': rec, 'rows': rows, 'events': events.get(d['id'], []), 'intel': intel}
        found = D.evaluate(ctx)
        if found:
            out[d['id']] = (d['name'], found)
    return out


def _demo_detection_at(f) -> int:
    """When a finding was raised: a little after the thing that caused it (the login, the first use of an address, the port opening), or at a seeded time in the last hour and a half."""
    t = now()
    ev = f.get('evidence') or {}
    cause = max([v for k, v in ev.items() if (k.endswith('_at') or k == 'first_used') and isinstance(v, int) and not isinstance(v, bool)] or [0])
    rng = _seeded_random('detection-raised', f['key'])
    if cause:
        return min(t - 60, cause + rng.randint(30, 240))
    return t - rng.randint(300, 5400)


def build_detections() -> dict:
    """What the Detections rules found at the last sweep -> detections.json (8.0.0): {dev_id: {found, alerted}}, the findings the rules themselves find over the demo's other stores,
    stored the way detections_handlers keeps them, and each one marked as raised at the time of its alert."""
    D = _detections_module()
    out = {}
    for dev_id, (_name, found) in _demo_findings().items():
        shown = found[:_DETECTION_SHOWN]
        out[dev_id] = {'found': [D.compact(f) for f in shown], 'alerted': {f['key']: _demo_detection_at(f) for f in shown}}
    return out


# 8.0.4: what the AI hunt found in the demo: (host, severity, seconds ago, title, why, address, blocked on the host, why not, log lines). The first one was blocked, so the
# Active blocks tab has a row of the hunt's own; the second is below the severity that blocks. Its address goes into the attackers table and each finding has its alert,
# as aihunt_handlers._hunt leaves them.
_DEMO_AI_MODEL = 'llama3.1'
_DEMO_AI_FINDINGS = (
    ('gt01', 'high', 7200, 'Password guessing followed by a sign-in', 'Many failed passwords for root from one address, then an accepted one.', '185.220.101.45', True, '',
     (('journal', 'sshd[812]: Failed password for root from 185.220.101.45 port 40022 ssh2'), ('journal', 'sshd[812]: Accepted password for root from 185.220.101.45 port 40031 ssh2'))),
    ('ng01', 'medium', 10800, 'Requests probing for configuration files', 'One address asked for environment and version-control files.', '198.51.100.23', False,
     'below the severity that blocks',
     (('/var/log/nginx/access.log', '198.51.100.23 "GET /.env HTTP/1.1" 404'), ('/var/log/nginx/access.log', '198.51.100.23 "GET /.git/config HTTP/1.1" 404'))),
)


def build_ai_hunt() -> dict:
    """What the AI hunt has read and found -> aihunt.json (8.0.4), stored the way aihunt_handlers keeps it. The hunt is off in the demo (no model is called), so the tab
    shows two findings from earlier."""
    t = now()
    out = {'hosts': {}, 'findings': [], 'last_run': t - 1800}
    for i, (dev_id, severity, ago, title, why, ip, blocked, refused, lines) in enumerate(_DEMO_AI_FINDINGS):
        out['hosts'][dev_id] = {'last': t - ago, 'seen': [], 'read': len(lines)}
        out['findings'].append({'id': f'h-demo{i}', 'ts': t - ago, 'device_id': dev_id, 'severity': severity, 'title': title, 'why': why, 'ips': [ip],
                                'actions': [{'ip': ip, 'done': 'host firewall' if blocked else '', 'why': refused}],
                                'model': _DEMO_AI_MODEL, 'evidence': [{'source': s, 'line': line} for s, line in lines]})
    out['findings'].reverse()          # oldest first, as the server stores them
    dev_id, _sev, ago, title, why, ip, _blocked, _refused, lines = _DEMO_AI_FINDINGS[0]
    answer = json.dumps({'findings': [{'title': title, 'severity': 'high', 'why': why, 'lines': [1, 2], 'attackers': ['IP1']}]})
    sent = '\n'.join(['--- journal'] + [f'{n}: {line.replace(ip, "IP1")}' for n, (_s, line) in enumerate(lines, 1)])
    out['log'] = [   # oldest first
        {'at': t - ago, 'since': t - ago, 'outcome': 'ok', 'device_id': dev_id, 'why': '', 'provider': 'ollama', 'model': _DEMO_AI_MODEL, 'seconds': 14.2, 'lines': 220, 'held': 912,
         'files': [['journal', 74, 200], ['/var/log/auth.log', 73, 400], ['/var/log/syslog', 73, 312]], 'sent': sent, 'answer': answer, 'reported': 1, 'kept': 1, 'alerts': 1,
         'auto_block': True, 'blocks': [{'ip': ip, 'done': 'host firewall', 'why': ''}]},
        {'at': t - 1800, 'since': t - 1800, 'outcome': 'nothing', 'device_id': dev_id, 'why': 'every line the server holds for this host was read before'},
    ]
    return out


def _demo_ai_hunt_intel(attackers, blocks) -> None:
    """The addresses of the findings in Threat Intel's two tables (aihunt_handlers._into_attackers and _act)."""
    t = now()
    for dev_id, _sev, ago, _title, _why, ip, blocked, _refused, lines in _DEMO_AI_FINDINGS:
        att = attackers.setdefault(ip, {'first_seen': t - ago, 'last_seen': t - ago, 'devices': {}})
        att['devices'][dev_id] = {'count': len(lines), 'unit': 'ai-hunt', 'at': t - ago}
        if blocked:
            blocks.setdefault(dev_id, {})[ip] = {'at': t - ago, 'until': t - ago + 24 * 3600, 'by': 'ai-hunt', 'kind': 'ai'}


def _demo_ai_hunt_alert_specs() -> list:
    """The alert of each finding, in the payload aihunt_handlers._hunt sends: (event, severity, host, title, payload, acknowledged by, resolved by, seconds ago)."""
    names = {d['id']: d['name'] for d in FAKE_DEVICES}
    out = []
    for dev_id, severity, ago, title, why, ip, blocked, _refused, _lines in _DEMO_AI_FINDINGS:
        detail = f'AI hunt: {title}. {why}' + (f' Blocked: {ip} (host firewall).' if blocked else '')
        payload = {'name': names[dev_id], 'device_name': names[dev_id], 'device_id': dev_id, 'severity': severity, 'detail': detail[:400], 'label': title, 'ip': ip}
        out.append(('ai_hunt_finding', severity, dev_id, 'AI Hunt Finding', payload, None, None, ago))
    return out


def _demo_detection_alert_specs() -> list:
    """The alerts a sweep raised for those findings, in the payload detections_handlers._raise sends: (event, severity, host, title, payload, acknowledged by, resolved by, seconds ago)."""
    out = []
    t = now()
    for dev_id, (name, found) in _demo_findings().items():
        for f in found[:_DETECTION_SHOWN]:
            payload = {'device_id': dev_id, 'device_name': name, 'name': name, 'rule': f['rule'], 'severity': f['severity'], 'detail': f['detail']}
            for k in ('ip', 'port', 'process'):
                if f.get(k) not in (None, ''):
                    payload[k] = f[k]
            out.append(('detection_found', f['severity'], dev_id, 'Detection', payload, None, None, t - _demo_detection_at(f)))
    return out


# 8.0.2: the security news watch. Its feed is an address that never resolves (example.net is reserved for documentation) and the watch is off, so the demo never tries to
# read a real feed; the card shows what a read found and what the watch did about each item.
_DEMO_NEWS_FEED = 'https://news.example.net/security.xml'


def build_news_watch() -> dict:
    """What the security news watch has read -> news_watch.json (8.0.2): one feed, the critical items it found (newest first) and what the watch did about each.

    The oldest of the first two names software that runs on the demo hosts (PHP) and started a scan; the newest (nginx, which some of them also expose to the Internet) came
    inside the six hours after it, so it raised an alert and waited. Of the next three, one names software that is installed and does not run (openssl) and two name nothing a
    host has, so they are only listed; the last was on the feed when the watch first read it."""
    t = now()
    rows = [
        # (title, reasons, cvss, software, outcome, seconds ago, CVE ids). The ids are CVE-2099-nnnn, as the demo's Windows program findings are, so that none is taken for a real finding.
        ('nginx patches an HTTP/2 flaw that attackers already use', ['critical', 'exploited'], None, ['nginx'], 'scan_waiting', 3600 + 300, ['CVE-2099-2001']),
        ('PHP fixes critical flaws that allow remote code execution', ['critical', 'unauth_exec'], None, ['php'], 'scanned', 2 * 3600 + 900, []),
        ('Critical flaw in a network appliance is exploited before a fix exists', ['critical', 'zero_day', 'exploited'], None, [], 'listed', 5 * 3600, []),
        ('Router vendor rates a firmware flaw CVSS 9.8', ['cvss'], 9.8, [], 'listed', 9 * 3600, ['CVE-2099-2002']),
        ('A library flaw is added to the CISA list of exploited vulnerabilities', ['kev'], None, ['openssl'], 'listed', 14 * 3600, []),
        ('Critical flaw in a browser engine lets a web page run code', ['critical', 'unauth_exec'], None, [], 'baseline', 30 * 3600, []),
    ]
    items = []
    for n, (title, reasons, cvss, software, outcome, ago, cves) in enumerate(rows, 1):
        items.append({'id': 'demonews%08x' % n, 'feed': 'Example Security News', 'title': title, 'link': 'https://news.example.net/2026/11/%d.html' % n, 'published': t - ago,
                      'seen_at': t - ago + 600, 'reasons': reasons, 'cves': cves, 'cvss': cvss, 'software': software, 'outcome': outcome})
    return {
        'feeds': {_DEMO_NEWS_FEED: {'title': 'Example Security News', 'baselined': True, 'seen': {i['id']: i['seen_at'] for i in items}, 'last_try': t - 900, 'last_ok': t - 900,
                                    'last_error': '', 'fail_streak': 0, 'last_new': 2, 'last_critical': 1}},
        'items': items,
        'last_run': t - 900,
        'last_scan_at': items[1]['seen_at'],
    }


def build_patch_previews() -> dict:
    """The last upgrade plan of one Linux host -> patch_previews.json (7.4.9).

    {dev_id: {pending, plan}}. The plan is what patch_plan.parse returns for a Debian 12 host that has a security kernel
    waiting, one package held on purpose and an old kernel image the run will clean up. The values are plain data, so the
    demo needs no agent: the Approvals page offers it next to the parked upgrade of the same host."""
    t = now() - 120
    plan = {
        'status': 'done', 'error': '', 'manager': 'apt', 'mode': 'standard', 'host_time': t, 'lists_at': t - 7200,
        'lists_age_s': 7200,
        'upgrades': [
            {'name': 'libc6', 'from': '2.36-9+deb12u8', 'to': '2.36-9+deb12u9', 'security': True,
             'source': 'Debian-Security:12/stable-security'},
            {'name': 'openssl', 'from': '3.0.15-1~deb12u1', 'to': '3.0.16-1~deb12u1', 'security': True,
             'source': 'Debian-Security:12/stable-security'},
            {'name': 'libssl3', 'from': '3.0.15-1~deb12u1', 'to': '3.0.16-1~deb12u1', 'security': True,
             'source': 'Debian-Security:12/stable-security'},
            {'name': 'curl', 'from': '7.88.1-10+deb12u8', 'to': '7.88.1-10+deb12u9', 'security': False,
             'source': 'Debian:12.8/stable'},
            {'name': 'tzdata', 'from': '2024a-0+deb12u1', 'to': '2024b-0+deb12u1', 'security': False,
             'source': 'Debian:12.8/stable'},
        ],
        'installs': [
            {'name': 'linux-image-6.1.0-29-amd64', 'to': '6.1.123-1', 'security': True,
             'source': 'Debian-Security:12/stable-security'},
        ],
        'removals': [],
        'kept_back': [{'name': 'docker-ce', 'held': True}],
        'deferred': [],
        'autoremove': ['linux-image-6.1.0-25-amd64'],
        'counts': {'upgrade': 5, 'install': 1, 'remove': 0, 'kept_back': 1, 'security': 4},
        'kernel': True, 'reboot_likely': True, 'reboot_reasons': ['linux-image-6.1.0-29-amd64', 'libc6'],
        'download_bytes': None, 'truncated': False, 'partial': False, 'skipped': 0, 'raw': '',
        'id': 'pp-' + _stable_hex('patchplan', 'gt01')[:12], 'at': t, 'requested_at': t - 20, 'by': 'alice', 'rc': 0,
    }
    return {'gt01': {'pending': None, 'plan': plan}}


def build_smart_history() -> dict:
    """Per-disk SMART attribute trend history → smart_history.json.

    Schema verified against _maybe_sample_smart/_disk_key/_disk_health_view
    (api.py:22723/22717/22772): {dev_id: {serial: {device, model, samples:[{date,
    ts, realloc, pending, wear, temp}]}}}. disk_key is the SERIAL — re-derived by
    replaying build_hardware's _seeded_random('hardware', dev_id) draw order
    (serial → pending → temp → power_on_hours), so it MUST stay in lockstep with
    build_hardware. tnas /dev/sdc shows growing reallocated sectors → a high-risk
    predictive row; the rest trend flat."""
    import datetime as _dt
    _UTC = _dt.timezone.utc
    DAY = 86400
    specs = {
        'tnas':  [('/dev/sda', 'PASSED', 'WDC WD40EFRX', 0),
                  ('/dev/sdb', 'PASSED', 'WDC WD40EFRX', 0),
                  ('/dev/sdc', 'FAILED', 'WDC WD40EFRX', 24),
                  ('/dev/sdd', 'PASSED', 'WDC WD40EFRX', 0)],
        'pmx01': [('/dev/nvme0n1', 'PASSED', 'Samsung SSD 980 1TB', 0)],
        'nc01':  [('/dev/sda', 'PASSED', 'Crucial MX500', 0)],
        'bk01':  [('/dev/sda', 'PASSED', 'Seagate IronWolf', 0),
                  ('/dev/sdb', 'PASSED', 'Seagate IronWolf', 0)],
        'gt01':  [('/dev/sda', 'PASSED', 'Samsung SSD 870', 0)],
    }
    n = 30
    out = {}
    for dev_id, disk_specs in specs.items():
        hw_rng = _seeded_random('hardware', dev_id)
        rec = {}
        for device, health, model, realloc in disk_specs:
            serial = f"S{hw_rng.randint(10**9, 10**10 - 1)}"   # draw 1
            pending0 = hw_rng.randint(1, 4) if realloc else 0  # draw 2 (only if realloc)
            hw_rng.randint(30, 44)                             # draw 3: temp (consume)
            hw_rng.randint(8000, 41000)                        # draw 4: power_on_hours
            srng = _seeded_random('smarthist', dev_id, serial)
            samples = []
            for i in range(n):
                ts = now() - (n - 1 - i) * DAY
                day = _dt.datetime.fromtimestamp(ts, _UTC).strftime('%Y-%m-%d')
                if realloc:
                    samples.append({'date': day, 'ts': ts,
                                    'realloc': realloc + int(round((i / (n - 1)) * 14)),
                                    'pending': pending0 + (1 if i > n // 2 else 0),
                                    'wear': None, 'temp': srng.randint(36, 44)})
                else:
                    samples.append({'date': day, 'ts': ts, 'realloc': 0,
                                    'pending': 0, 'wear': None,
                                    'temp': srng.randint(30, 40)})
            rec[serial] = {'device': device, 'model': model, 'samples': samples}
        out[dev_id] = rec
    return out


# ─── Runbooks / automation / maintenance / inbound webhooks / misc ──────────
def build_runbooks() -> dict:
    """AI-generated per-device runbooks → runbooks.json (Runbook drawer tab).

    Schema verified against handle_runbook_get/generate (api.py ~21742/21831):
    {dev_id: {content, generated_at, generated_by, model, tokens_in, tokens_out,
    elapsed_ms}}. Seeded on the critical-infra hosts."""
    bodies = {
        'pmx01': ("# Runbook — proxmox.lab\n\n## Overview\n"
                  "Primary Proxmox VE hypervisor (Debian 12), group `infra`, tags "
                  "`hypervisor`, `critical`. Hosts the lab's VMs and LXC containers.\n\n"
                  "## Health checks\n- `systemctl status pve-cluster pvedaemon pveproxy`\n"
                  "- `pvecm status` — quorum + node membership\n- `zpool status -x`\n\n"
                  "## Common incidents\n1. **pveproxy 8006 unreachable** — "
                  "`systemctl restart pveproxy`; check `journalctl -u pveproxy -n 50`.\n"
                  "2. **High load** — find the noisy guest with `qm list` / `pct list`.\n\n"
                  "## Escalation\nTagged `critical` — page on-call before rebooting; "
                  "live-migrate or shut down guests cleanly first."),
        'tnas': ("# Runbook — truenas.lab\n\n## Overview\n"
                 "Storage / NAS host (Debian 12), tags `nas`, `critical`, `backup`. "
                 "Serves the `tank` ZFS pool over NFS/SMB.\n\n## Health checks\n"
                 "- `zpool status tank` — pool state + last scrub\n"
                 "- `zfs list -o name,used,avail tank`\n- `smartctl -H /dev/sdX`\n\n"
                 "## Common incidents\n1. **Pool DEGRADED** — `zpool status -v tank` to "
                 "find the faulted vdev; `zpool replace` and resilver.\n"
                 "2. **Scrub overdue** — `zpool scrub tank`.\n\n## Escalation\n"
                 "Holds fleet backups — never offline the pool without a confirmed "
                 "second copy on backup.lab."),
        'fw01': ("# Runbook — opnsense.lab\n\n## Overview\n"
                 "Edge firewall (Debian 12), tags `firewall`, `critical`. Default "
                 "gateway 10.0.0.254.\n\n## Health checks\n- `ping 10.0.0.254` from "
                 "inside\n- `nft list ruleset | head`\n- WAN up + DNS resolving\n\n"
                 "## Common incidents\n1. **gateway_unreachable** — confirm the box is "
                 "up before assuming a WAN outage.\n2. **firewall_changed drift** — "
                 "review the rule diff in the drawer; revert unexpected changes.\n\n"
                 "## Escalation\nLoss of this host isolates the lab — any reboot is a "
                 "change-window event."),
    }
    out = {}
    for i, (dev_id, content) in enumerate(bodies.items()):
        rng = _seeded_random('runbook', dev_id)
        out[dev_id] = {'content': content,
                       'generated_at': now() - 86400 * (3 + i) - rng.randint(0, 7200),
                       'generated_by': rng.choice(['alice', 'bob']),
                       'model': 'claude-opus-4-8',
                       'tokens_in': rng.randint(1800, 3200),
                       'tokens_out': rng.randint(600, 1100),
                       'elapsed_ms': rng.randint(9000, 42000)}
    return out


def build_automation_rules() -> dict:
    """Event→action automation rules → automation_rules.json (Automation page).

    Schema verified against handle_automation_rules_list + _validate_rule
    (api.py:4981/4943): {'rules': [...]}. Events are real WEBHOOK_EVENTS;
    run_script.script_id references scripts.json ids; notify.dest_id references
    config.json webhook_urls[].id — all seeded elsewhere here."""
    base = now() - 86400 * 25
    return {'rules': [
        {'id': 'r-' + _stable_hex('autorule', 'svc-restart'),
         'name': 'Restart nginx when it goes down', 'enabled': True,
         'match': {'events': ['service_down'], 'severities': ['high', 'critical'],
                   'device_match': {'device_id': '', 'group': '', 'tags': ['web']}},
         'actions': [{'type': 'run_script', 'script_id': 'demo-rotate-nginx-logs'}],
         'cooldown_seconds': 300, 'created': base, 'actor': 'alice',
         'last_fired': now() - 86400 * 2, 'fire_count': 3},
        {'id': 'r-' + _stable_hex('autorule', 'crit-notify'),
         'name': 'Page ops on any critical metric', 'enabled': True,
         'match': {'events': ['metric_critical', 'device_offline'],
                   'severities': ['critical'],
                   'device_match': {'device_id': '', 'group': 'infra', 'tags': []}},
         'actions': [{'type': 'notify', 'dest_id': 'wh_pushover_demo'}],
         'cooldown_seconds': 120, 'created': base + 86400 * 4, 'actor': 'bob',
         'last_fired': now() - 3600 * 9, 'fire_count': 11},
        {'id': 'r-' + _stable_hex('autorule', 'storage-notify'),
         'name': 'Notify on storage degradation', 'enabled': True,
         'match': {'events': ['storage_degraded', 'scrub_overdue', 'smart_failure'],
                   'severities': [],
                   'device_match': {'device_id': '', 'group': '',
                                    'tags': ['storage', 'nas']}},
         'actions': [{'type': 'notify', 'dest_id': 'wh_discord_demo'}],
         'cooldown_seconds': 600, 'created': base + 86400 * 9, 'actor': 'alice',
         'last_fired': 0, 'fire_count': 0},
        {'id': 'r-' + _stable_hex('autorule', 'cert-prune-disabled'),
         'name': 'Prune ZFS snapshots when disk fills', 'enabled': False,
         'match': {'events': ['metric_warning'], 'severities': ['medium', 'high'],
                   'device_match': {'device_id': 'tnas', 'group': '', 'tags': []}},
         'actions': [{'type': 'run_script', 'script_id': 'demo-zfs-snapshot-prune'}],
         'cooldown_seconds': 1800, 'created': base + 86400 * 12, 'actor': 'bob',
         'last_fired': 0, 'fire_count': 0},
    ]}


def build_maintenance() -> dict:
    """Maintenance / change windows → maintenance.json.

    Schema verified against handle_maintenance_list/add (api.py:37337/37363):
    {'windows': [{id, reason, scope, target, start, end, cron, duration, events,
    gate_exec, created_by, created_at}]}. `active`/`target_name` are reader-added.
    events ⊆ SUPPRESSIBLE_EVENTS."""
    base = now() - 86400 * 20
    return {'windows': [
        {'id': _stable_hex('maint', 'nightly-storage', nbytes=8),
         'reason': 'Nightly backup window — suppress storage churn',
         'scope': 'group', 'target': 'storage', 'start': '', 'end': '',
         'cron': '0 2 * * *', 'duration': 7200,
         'events': ['service_down', 'service_up', 'cve_found'],
         'gate_exec': False, 'created_by': 'alice', 'created_at': base},
        {'id': _stable_hex('maint', 'pmx-upgrade', nbytes=8),
         'reason': 'Proxmox kernel upgrade + reboot', 'scope': 'device',
         'target': 'pmx01', 'start': _iso_in_days(3) + 'T01:00:00Z',
         'end': _iso_in_days(3) + 'T03:00:00Z', 'cron': '', 'duration': 0,
         'events': ['device_offline', 'device_online', 'monitor_down', 'monitor_up'],
         'gate_exec': False, 'created_by': 'bob', 'created_at': base + 86400 * 6},
        {'id': _stable_hex('maint', 'fw-change', nbytes=8),
         'reason': 'Firewall change window (exec gated)', 'scope': 'device',
         'target': 'fw01', 'start': '', 'end': '', 'cron': '0 3 * * 0',
         'duration': 3600, 'events': [], 'gate_exec': True,
         'created_by': 'alice', 'created_at': base + 86400 * 11},
        # v7.0.2 shipped site-, tag- and smart-group-scoped windows and the
        # demo used only 'device' and 'group', so the release's own headline
        # had nothing behind it. _MAINTENANCE_SCOPES is
        # (device, group, site, tag, smart, global); the targets are a site id,
        # a tag the fleet actually carries, and a smart_groups.json key.
        {'id': _stable_hex('maint', 'edge-site', nbytes=8),
         'reason': 'London edge — quarterly power work at the DC',
         'scope': 'site', 'target': SITE_EDGE,
         'start': _iso_in_days(9) + 'T22:00:00Z',
         'end': _iso_in_days(10) + 'T04:00:00Z', 'cron': '', 'duration': 0,
         'events': ['device_offline', 'device_online', 'monitor_down', 'monitor_up'],
         'gate_exec': False, 'created_by': 'alice', 'created_at': base + 86400 * 14},
        {'id': _stable_hex('maint', 'laptop-patch', nbytes=8),
         'reason': 'Laptops patch and reboot on Wednesday mornings',
         'scope': 'tag', 'target': 'laptop', 'start': '', 'end': '',
         'cron': '0 8 * * 3', 'duration': 5400,
         'events': ['device_offline', 'device_online', 'reboot_required',
                    'patch_alert'],
         'gate_exec': False, 'created_by': 'bob', 'created_at': base + 86400 * 15},
        {'id': _stable_hex('maint', 'critical-infra', nbytes=8),
         'reason': 'Critical infra — smart group, monthly firmware window',
         'scope': 'smart', 'target': 'critical-infra', 'start': '', 'end': '',
         'cron': '0 1 1 * *', 'duration': 10800,
         'events': ['device_offline', 'device_online', 'service_down', 'service_up'],
         'gate_exec': True, 'created_by': 'alice', 'created_at': base + 86400 * 16},
        # 7.4.9: a window that follows a named time period (Settings, Time periods) instead of carrying its own times
        {'id': _stable_hex('maint', 'sunday-period', nbytes=8),
         'reason': 'Weekly change window (follows the Sunday change window time period)',
         'scope': 'tag', 'target': 'critical', 'start': '', 'end': '', 'cron': '', 'duration': 0,
         'period': 'tp-c4a9e001', 'events': ['device_offline', 'device_online'],
         'gate_exec': False, 'created_by': 'alice', 'created_at': base + 86400 * 17},
    ]}


def build_inbound_webhooks() -> dict:
    """Inbound webhook / syslog receiver tokens → inbound_webhooks.json.

    Schema verified against handle_inbound_webhooks_list/create (api.py:32084):
    {'tokens': [{id, label, token (rpwi_…), kind, scope_device_id, scope_tag,
    enabled, created_by, created_at, last_seen, hit_count}]}. The list handler
    strips `token` and emits token_preview. syslog kind MUST set scope_device_id."""
    base = now() - 86400 * 18
    return {'tokens': [
        {'id': 'iwh_' + _stable_hex('inwh', 'grafana', nbytes=4),
         'label': 'Grafana Alertmanager',
         'token': 'rpwi_' + _stable_hex('intok', 'grafana', nbytes=18),
         'kind': 'alert', 'scope_device_id': None, 'scope_tag': None,
         'enabled': True, 'created_by': 'alice', 'created_at': base,
         'last_seen': now() - 3600 * 5, 'hit_count': 42},
        {'id': 'iwh_' + _stable_hex('inwh', 'uptimekuma', nbytes=4),
         'label': 'Uptime Kuma',
         'token': 'rpwi_' + _stable_hex('intok', 'uptimekuma', nbytes=18),
         'kind': 'alert', 'scope_tag': 'web', 'scope_device_id': None,
         'enabled': True, 'created_by': 'bob', 'created_at': base + 86400 * 5,
         'last_seen': now() - 86400 * 2, 'hit_count': 7},
        {'id': 'iwh_' + _stable_hex('inwh', 'syslog-fw', nbytes=4),
         'label': 'opnsense syslog',
         'token': 'rpwi_' + _stable_hex('intok', 'syslog-fw', nbytes=18),
         'kind': 'syslog', 'scope_device_id': 'fw01', 'scope_tag': None,
         'enabled': True, 'created_by': 'alice', 'created_at': base + 86400 * 8,
         'last_seen': now() - 1800, 'hit_count': 318},
        {'id': 'iwh_' + _stable_hex('inwh', 'old-disabled', nbytes=4),
         'label': 'Old Prometheus (disabled)',
         'token': 'rpwi_' + _stable_hex('intok', 'old-disabled', nbytes=18),
         'kind': 'alert', 'scope_device_id': None, 'scope_tag': None,
         'enabled': False, 'created_by': 'bob', 'created_at': base - 86400 * 30,
         'last_seen': now() - 86400 * 40, 'hit_count': 159},
    ]}


def build_cmd_library() -> dict:
    """Saved one-liner command library → cmd_library.json.

    Schema verified against handle_cmd_library_list/add (api.py:19093):
    {'snippets': [{id, name, cmd, description, created}]}."""
    base = now() - 86400 * 22
    rows = [
        ('Disk usage by mount', 'df -hT -x tmpfs -x devtmpfs',
         'Human-readable filesystem usage, excluding pseudo filesystems'),
        ('Top 10 memory hogs', 'ps -eo pid,comm,%mem,%cpu --sort=-%mem | head -n 11',
         'Quickly find what is eating RAM'),
        ('Listening sockets', 'ss -tulpn',
         'All listening TCP/UDP sockets with owning process'),
        ('Failed systemd units', 'systemctl --failed --no-legend',
         'List units in the failed state'),
        ('Recent auth failures',
         "journalctl -u ssh -p warning --since '24h ago' --no-pager",
         'SSH auth warnings in the last day'),
        ('Docker disk reclaim', 'docker system df',
         'Show reclaimable Docker image/volume/build-cache space'),
    ]
    snippets = [{'id': _stable_hex('cmdlib', name, nbytes=6), 'name': name,
                 'cmd': cmd, 'description': desc, 'created': base + i * 3600}
                for i, (name, cmd, desc) in enumerate(rows)]
    return {'snippets': snippets}


def build_ai_usage() -> dict:
    """AI per-user-per-day request counter → ai_usage.json (rate-limit ledger).

    Schema verified against _ai_rate_limit_check (api.py:19940): flat dict keyed
    '<YYYY-MM-DD>:<actor>' → count. Non-today keys are GC'd on the next AI
    request, so only today's are seeded."""
    today = datetime.date.today().isoformat()
    return {f'{today}:alice': 6, f'{today}:bob': 2, f'{today}:demo': 1}


def build_rollouts() -> dict:
    """Staged agent/script rollouts → rollouts.json (canary→pilot→broad).

    Schema verified against handle_rollouts_list/create/_rollout_advance
    (api.py:29055/29065/28940): {'rollouts': [{id, name, action, script_id,
    rings:[{name, selector}], rings_state:[{state, dispatched_ids, ...}],
    auto_promote, verify_minutes, state, current_ring, history:[{ts,msg}],
    created_by, created_at, updated_at}]}. One in-flight 4.7.0 agent upgrade +
    one completed script rollout."""
    t0 = now() - 86400 * 2

    def ring(name, sel_type, sel_val=None, ids=None):
        s = {'type': sel_type}
        if sel_type == 'ids':
            s['ids'] = ids or []
        else:
            s['value'] = sel_val or ''
        return {'name': name, 'selector': s}

    upgrade = {
        'id': _stable_hex('rollout', 'agent-470', nbytes=8),
        'name': 'Agent 4.7.0 — fleet upgrade', 'action': 'upgrade', 'script_id': '',
        'rings': [ring('canary', 'ids', ids=['gt01', 'ha01']),
                  ring('pilot', 'group', 'services'),
                  ring('broad', 'group', 'infra')],
        'rings_state': [
            {'state': 'done', 'dispatched_ids': ['gt01', 'ha01'],
             'dispatched_at': t0, 'done_at': t0 + 1800, 'total': 2,
             'ok_count': 2, 'failed_count': 0, 'queued': 2},
            {'state': 'verifying', 'dispatched_ids': ['pi1', 'ng01', 'nc01', 'vw01'],
             'dispatched_at': now() - 1200, 'total': 4, 'ok_count': 3,
             'failed_count': 0, 'queued': 4},
            {'state': 'pending', 'dispatched_ids': [], 'total': 0,
             'ok_count': 0, 'failed_count': 0}],
        'auto_promote': False, 'verify_minutes': 30, 'state': 'running',
        'current_ring': 1,
        'history': [
            {'ts': t0, 'msg': 'created — upgrade, 3 ring(s), manual promote'},
            {'ts': t0, 'msg': 'started'},
            {'ts': t0 + 60, 'msg': 'ring 1/3 "canary" dispatched to 2 host(s)'},
            {'ts': t0 + 1800, 'msg': 'ring 1 done — 2/2 verified'},
            {'ts': now() - 1260, 'msg': 'manually promoted to ring 2'},
            {'ts': now() - 1200, 'msg': 'ring 2/3 "pilot" dispatched to 4 host(s)'}],
        'created_by': 'alice', 'created_at': t0, 'updated_at': now() - 1200,
    }
    script_done = {
        'id': _stable_hex('rollout', 'logrotate', nbytes=8),
        'name': 'Rotate nginx logs — web tier', 'action': 'script',
        'script_id': 'demo-rotate-nginx-logs',
        'rings': [ring('web', 'tag', 'web')],
        'rings_state': [
            {'state': 'done', 'dispatched_ids': ['ng01'],
             'dispatched_at': now() - 86400 * 5,
             'done_at': now() - 86400 * 5 + 600, 'total': 1, 'ok_count': 1,
             'failed_count': 0, 'queued': 1}],
        'auto_promote': True, 'verify_minutes': 15, 'state': 'done',
        'current_ring': 0,
        'history': [
            {'ts': now() - 86400 * 5 - 120, 'msg': 'created — script, 1 ring(s), auto promote'},
            {'ts': now() - 86400 * 5 - 60, 'msg': 'started'},
            {'ts': now() - 86400 * 5, 'msg': 'ring 1/1 "web" dispatched to 1 host(s)'},
            {'ts': now() - 86400 * 5 + 600, 'msg': 'ring 1 done — 1/1 verified'},
            {'ts': now() - 86400 * 5 + 600, 'msg': 'rollout complete'}],
        'created_by': 'bob', 'created_at': now() - 86400 * 5 - 120,
        'updated_at': now() - 86400 * 5 + 600,
    }
    return {'rollouts': [upgrade, script_done]}


def build_gpu_history() -> dict:
    """Per-GPU telemetry trend samples → gpu_history.json (GPU-page sparklines).

    Mirrors what _maybe_sample_gpu writes: {dev_id: {gpu_idx: {name, vendor,
    samples:[{ts, temp, util, mem}]}}}. ~48 samples (~4h at the 5-min hardware
    cadence) per GPU, oscillating around the CURRENT reading from build_hardware
    and ending exactly on it, so the sparkline looks alive and matches the card."""
    hw = build_hardware()
    n, step = 48, 300
    out = {}
    for dev_id, rec in hw.items():
        gpus = rec.get('gpus') or []
        if not gpus:
            continue
        g_out = {}
        for idx, g in enumerate(gpus):
            rng = _seeded_random('gpuhist', dev_id, idx)
            cur_t, cur_u = g.get('temp_c'), g.get('util_pct')
            mu, mt = g.get('mem_used_mb'), g.get('mem_total_mb')
            cur_m = round(100.0 * mu / mt, 1) if mu and mt else None
            samples = []
            for i in range(n):
                ts = now() - (n - 1 - i) * step
                if i == n - 1:                      # newest sample == live value
                    t, u, m = cur_t, cur_u, cur_m
                else:
                    t = (round((cur_t or 0) + rng.uniform(-8, 4), 1)
                         if cur_t is not None else None)
                    u = (max(0, min(100, round((cur_u or 0) + rng.uniform(-25, 15))))
                         if cur_u is not None else None)
                    m = (max(0.0, min(100.0, round((cur_m or 0) + rng.uniform(-10, 8), 1)))
                         if cur_m is not None else None)
                samples.append({'ts': ts, 'temp': t, 'util': u, 'mem': m})
            g_out[str(idx)] = {'name': g.get('name', ''),
                               'vendor': g.get('vendor', ''), 'samples': samples}
        out[dev_id] = g_out
    return out


# ─── per-sensor temperature history (the Thermal page charts any row of its sensor table) ─────────────────
# thermal_sensors.py names a series "<kind>|<label>" after the row it belongs to; an empty label reads as the
# page prints it. test_thermal_sensor_history holds this seeder to the module's own reader.
_SENSOR_DEFAULT_LABEL = {'sensor': 'sensor', 'disk': 'disk', 'gpu': 'GPU'}
_SENSOR_MAX_SERIES = 24


def _seed_sensor_readings(rec):
    """[(series name, current °C)] for a seeded hardware record: board sensors, SMART disks and GPUs."""
    out, seen = [], set()

    def add(kind, label, value):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return
        if not -40.0 <= value <= 150.0 or value in (127, -128):
            return
        key = f"{kind}|{label or _SENSOR_DEFAULT_LABEL[kind]}"
        if key not in seen:
            seen.add(key)
            out.append((key, float(value)))

    for t in ((rec.get('hardware') or {}).get('temps') or []):
        add('sensor', t.get('label'), t.get('current_c'))
    for d in (rec.get('smart') or []):
        add('disk', d.get('device'), d.get('temperature_c'))
    for g in (rec.get('gpus') or []):
        add('gpu', g.get('name'), g.get('temp_c'))
    return out[:_SENSOR_MAX_SERIES]


def _thermal_span(dev_id, devices, t_now):
    """How far back a seeded host's temperatures reach: its own tenure, 3 days to 2 years."""
    enrolled = (devices.get(dev_id) or {}).get('enrolled_at') or (t_now - 120 * 86400)
    return max(3 * 86400, min(730 * 86400, t_now - int(enrolled)))


def _seed_sensor_series(dev_id, rec, hottest_c, devices, want_ring=True, want_hourly=True):
    """(ring, hourly) for one host: {key: [[ts, °C], ...]} for the last day at the 15-minute spacing the ring
    keeps, and {key: [[hour, min, max, sum, n], ...]} for the last 30 days, the way fold_hourly leaves them.

    Every sensor follows the host's own hottest-reading curve, held apart by the gap it has to the hottest
    sensor now plus a small wobble of its own. So the hottest sensor's chart is the chart of the hottest
    reading, and the others run below it the way sensors on one board do."""
    readings = _seed_sensor_readings(rec)
    if not readings:
        return {}, {}
    t_now = now()
    hot = _thermal_curve(dev_id, hottest_c, t_now, _thermal_span(dev_id, devices, t_now))
    ring, hourly = {}, {}
    for key, cur in readings:
        phase = _seeded_random('sensorphase', dev_id + key).uniform(0, 6.283)
        gap = cur - hottest_c

        def wobble(ts, phase=phase):
            return 0.8 * math.sin(ts / 2400.0 + phase)

        def at(ts, gap=gap, wobble=wobble):
            return round(max(18.0, min(105.0, hot(ts) + gap + wobble(ts) - wobble(t_now))), 1)

        if want_ring:
            ring[key] = [[t_now - k * 900, at(t_now - k * 900)] for k in range(95, -1, -1)]
        if not want_hourly:
            continue
        buckets = {}
        for k in range(30 * 96 + 1):
            ts = t_now - k * 900
            value = at(ts)
            hour = ts - ts % 3600
            row = buckets.get(hour)
            if row is None:
                buckets[hour] = [hour, value, value, value, 1]
            else:
                row[1], row[2] = min(row[1], value), max(row[2], value)
                row[3], row[4] = round(row[3] + value, 2), row[4] + 1
        cutoff = t_now - 30 * 86400
        hourly[key] = [buckets[h] for h in sorted(buckets) if h >= cutoff]
    return ring, hourly


def build_thermal_history() -> dict:
    """Per-host hottest-temperature trend → thermal_history.json (v5.0.0 Thermal
    page sparkline). Mirrors _maybe_sample_temp: {dev_id: {samples:[{ts, temp}]}}.
    The hottest reading is max(board sensors, SMART disks, GPUs) from
    build_hardware, so the trend ends exactly on what the Thermal table shows.
    ~48 samples (~4h at the 5-min hardware cadence). Each host also carries `sensors`,
    the per-sensor ring of _maybe_sample_temp: a point every 15 minutes for a day."""
    hw = build_hardware()
    devices = build_devices()
    n, step = 48, 300
    out = {}
    for dev_id, rec in hw.items():
        vals = [t.get('current_c') for t in ((rec.get('hardware') or {}).get('temps') or [])
                if isinstance(t.get('current_c'), (int, float))]
        vals += [d.get('temperature_c') for d in (rec.get('smart') or [])
                 if isinstance(d.get('temperature_c'), (int, float))]
        vals += [g.get('temp_c') for g in (rec.get('gpus') or [])
                 if isinstance(g.get('temp_c'), (int, float))]
        if not vals:
            continue
        cur = float(max(vals))
        rng = _seeded_random('temphist', dev_id)
        samples = []
        for i in range(n):
            ts = now() - (n - 1 - i) * step
            temp = cur if i == n - 1 else round(max(20.0, cur + rng.uniform(-6, 3)), 1)
            samples.append({'ts': ts, 'temp': temp})
        out[dev_id] = {'samples': samples}
        ring, _hourly = _seed_sensor_series(dev_id, rec, cur, devices, want_hourly=False)
        if ring:
            out[dev_id]['sensors'] = ring
    return out


# ─── v6.4.2: long-range thermal roll-ups (the Thermal-page timeline) ─────────
# thermal_rollup.json is the thermal twin of metrics_rollup.json: per device,
# three tiers of {min,sum,max,n} buckets folded once an hour from the raw
# hottest-temperature samples. Expanding a host on Hardware → Thermal charts it
# (GET /api/devices/<id>/thermal/rollup?tier=…), so without a seed the demo's
# headline new chart is an empty state on every host — thermal_history.json only
# carries the ~4h sparkline ring.
_TR_TIERS = (
    # (tier name, bucket seconds, retention seconds) — mirrors api.py's
    # ROLLUP_*_SEC / ROLLUP_*_KEEP exactly, so the seeded store is prunable and
    # extendable by the real sweep without a reshape.
    ('fivemin', 300,   8 * 86400),
    ('hourly',  3600,  30 * 86400),
    ('daily',   86400, 730 * 86400),
)
# Cadence of the synthetic raw stream the tiers are folded from. Production's
# hardware cycle is ~5 min; the seeder uses 15 min so that one file doesn't
# dwarf the whole demo dataset — 5 min over 8 days is 2,300 five-minute buckets
# per host (~3.5 MB, against ~0.6 MB for every other seeded file combined) for
# detail no chart can show, since the client folds each tier to <=300 points
# anyway. ONE cadence for every tier, so the min/max band never changes width
# at a seam between differently-sampled stretches of history.
_TR_STRIDE = 900


def _thermal_curve(dev_id, base_c, t_now, span):
    """Return f(ts) -> °C for one host: a deterministic temperature curve with
    the shape real hardware has, not noise.

    Layered, all smooth (autocorrelated) rather than per-sample random, so a
    bucket's min/max depends on the weather and the workload and not on how
    densely the seeder happened to sample:

      * a diurnal swing peaking mid-afternoon (ambient + daytime load),
      * a seasonal swing peaking in July (the payoff of the 2-year view),
      * a gentle weekly rhythm (busier on weekdays),
      * three slow wobbles (hours / days / weeks) so a day isn't a clean sine,
      * a slow upward drift over the whole window — dust,
      * and, for most hosts, one multi-day hot spell that ramps in and out:
        the clogged fan you want the long view to show you.

    f(t_now) == base_c exactly, so the timeline's newest point is the value the
    Thermal table and the row sparkline are showing.
    """
    rng = _seeded_random('thermalrollup', dev_id)
    diurnal = rng.uniform(2.0, 5.5)
    seasonal = rng.uniform(2.0, 5.0)
    weekly = rng.uniform(0.3, 1.4)
    # (amplitude °C, period/2pi seconds, phase) — ~5.3 h, ~2.7 d, ~11 d.
    wobble = [(rng.uniform(0.2, 0.8), 3037.0, rng.uniform(0, 6.283)),
              (rng.uniform(0.4, 1.6), 37127.0, rng.uniform(0, 6.283)),
              (rng.uniform(0.3, 1.2), 151264.0, rng.uniform(0, 6.283))]
    drift = rng.uniform(0.0, 2.5)
    hot = None
    if rng.random() < 0.6:
        hot = (t_now - span * rng.uniform(0.15, 0.8),      # start
               rng.uniform(2.5, 6.0) * 86400,              # width
               rng.uniform(5.0, 11.0))                     # peak °C above normal
    fspan = float(max(1, span))
    tau = 2 * math.pi

    def delta(ts):
        lt = time.localtime(ts)
        hod = lt.tm_hour + lt.tm_min / 60.0
        d = (diurnal * math.sin(tau * (hod - 9.0) / 24.0)
             + seasonal * math.sin(tau * (lt.tm_yday - 111) / 365.25)
             + weekly * math.sin(tau * (lt.tm_wday + hod / 24.0 - 1.5) / 7.0))
        for amp, div, phase in wobble:
            d += amp * math.sin(ts / div + phase)
        d -= drift * (t_now - ts) / fspan
        if hot:
            start, width, peak = hot
            off = ts - start
            if 0.0 <= off <= width:
                # Raised cosine: no discontinuity, so the spell reads as a fan
                # slowly clogging and being cleaned, not as a step artefact.
                d += peak * 0.5 * (1.0 - math.cos(tau * off / width))
        return d

    anchor = delta(t_now)

    def f(ts):
        return round(max(18.0, min(105.0, base_c + delta(ts) - anchor)), 1)
    return f


def build_thermal_rollup() -> dict:
    """Per-host temperature roll-up tiers → thermal_rollup.json (v6.4.2 Thermal
    timeline). Shape mirrors run_thermal_rollup_if_due's store:
    {_meta:{last_run}, dev_id:{last_ts, fivemin|hourly|daily:[{ts,
    temp:{min,sum,max,n}}]}} — internal sums, not the min/avg/max the endpoint
    shapes on read.

    Two things keep it honest rather than merely non-empty:

      * the newest sample is the host's live hottest reading, taken from
        build_thermal_history, so the timeline ends exactly where the row's
        sparkline and the Thermal table do;
      * history reaches back to the device's own ``enrolled_at`` and no further.
        The demo fleet was enrolled 30–365 days ago, so no host claims two years
        of temperatures it could not have recorded — and the shorter-tenured
        hosts exercise the chart's "roll-up history starts <date>" caption.
    """
    t_now = now()
    devices = build_devices()
    hardware = build_hardware()
    out = {'_meta': {'last_run': t_now}}
    for dev_id, rec in build_thermal_history().items():
        samples = rec.get('samples') or []
        if not samples:
            continue
        base_c = samples[-1]['temp']
        span = _thermal_span(dev_id, devices, t_now)
        curve = _thermal_curve(dev_id, base_c, t_now, span)
        # Real collection cadences drift; jitter keeps every host's buckets from
        # landing on identical boundaries and gives the hourly tier a realistic
        # 3–5 samples per bucket instead of a fixed 4.
        jitter = _seeded_random('thermaljitter', dev_id)
        tiers = {name: {} for name, _sec, _keep in _TR_TIERS}
        age = 0
        while age <= span:
            ts = t_now - age + (jitter.randint(-120, 120) if age else 0)
            temp = curve(ts)
            for name, sec, keep in _TR_TIERS:
                if age > keep:
                    continue
                start = ts - ts % sec
                bucket = tiers[name].get(start)
                if bucket is None:
                    tiers[name][start] = {'ts': start,
                                          'temp': {'min': temp, 'sum': temp,
                                                   'max': temp, 'n': 1}}
                else:
                    agg = bucket['temp']
                    agg['min'] = min(agg['min'], temp)
                    agg['max'] = max(agg['max'], temp)
                    agg['sum'] = round(agg['sum'] + temp, 1)
                    agg['n'] += 1
            age += _TR_STRIDE
        row = {'last_ts': t_now}
        for name, _sec, keep in _TR_TIERS:
            # Same rule as _rollup_prune (bucket START >= now - keep), not just
            # "the sample was inside the window": a sample taken exactly at the
            # retention edge lands in a bucket that starts before it, and the
            # first real fold would drop that bucket. Seed what the sweep would
            # leave behind, so nothing changes shape an hour after seeding.
            cutoff = t_now - keep
            row[name] = [tiers[name][k] for k in sorted(tiers[name]) if k >= cutoff]
        # The per-sensor series: hourly buckets only, 30 days (thermal_sensors.fold_hourly's store).
        _ring, hourly = _seed_sensor_series(dev_id, hardware.get(dev_id) or {}, base_c, devices, want_ring=False)
        if hourly:
            row['sensors'] = {'last_ts': t_now, 'hourly': hourly}
        out[dev_id] = row
    return out


# ─── Reputation / DMARC / Resolver-health monitors (v4.8.0 / v4.9.0) ─────────
# These are standalone monitors (not per-device), so the demo seeds a small,
# realistic watchlist with a mix of healthy / weak / failing results — otherwise
# the pages render empty. Target and result builders share stable ids.

_DMARC_DOMAINS = [
    # (domain, dkim_selector, label, status, policy)
    ('example.com',      'default', 'Primary domain',  'ok',   'reject'),
    ('lab.local',        'mail',    'Internal mail',    'weak', 'none'),
    ('old-shop.example', '',        'Legacy storefront','fail', ''),
]


def _dmarc_id(domain):
    return 'dmarc_' + _stable_hex('dmarc', domain)


def build_dmarc_targets() -> dict:
    return {_dmarc_id(d): {'domain': d, 'dkim_selector': sel, 'label': lbl}
            for d, sel, lbl, _s, _p in _DMARC_DOMAINS}


def build_dmarc_results() -> dict:
    out = {}
    for d, _sel, _lbl, status, pol in _DMARC_DOMAINS:
        tid = _dmarc_id(d)
        if status == 'ok':
            out[tid] = {
                'status': 'ok', 'reasons': [],
                'dmarc': {'record': f'v=DMARC1; p={pol}; rua=mailto:dmarc@{d}', 'policy': pol},
                'spf':   {'record': 'v=spf1 include:_spf.google.com -all', 'all': '-all'},
                'dkim':  {'record': 'v=DKIM1; k=rsa; p=MIIBIjANBgkq...', 'present': True},
                'errors': {}, 'checked_at': now() - 3600}
        elif status == 'weak':
            out[tid] = {
                'status': 'weak',
                'reasons': ['DMARC policy is p=none (monitor only, not enforced)',
                            'SPF ends with ~all (softfail rather than -all)'],
                'dmarc': {'record': 'v=DMARC1; p=none', 'policy': 'none'},
                'spf':   {'record': 'v=spf1 include:mailgun.org ~all', 'all': '~all'},
                'dkim':  {'record': 'v=DKIM1; k=rsa; p=MIIBIjANBgkq...', 'present': True},
                'errors': {}, 'checked_at': now() - 7200}
        else:
            out[tid] = {
                'status': 'fail',
                'reasons': ['No DMARC record found', 'No SPF record found'],
                'dmarc': {}, 'spf': {}, 'dkim': {}, 'errors': {},
                'checked_at': now() - 10800}
    return out


# RFC-5737 documentation IPs — valid-looking public addresses that can never be
# real, so the demo never implies a real host is blacklisted.
# v7.0.2: listed_on entries were bare zone STRINGS. The only producer,
# ip_reputation.check_ip, appends {name, zone, codes, reason} dicts, and the
# Reputation table renders escHtml(z.name) — so the one listed IP's BLOCKLISTS
# cell read "undefined, undefined". `name`/`zone` are the pairs from
# ip_reputation.DEFAULT_DNSBLS; the codes are the 127.0.0.x return codes those
# zones actually answer with.
_REP_IPS = [
    # (ip, label, listed_on)
    ('203.0.113.10',  'Mail relay (prod)', []),
    ('198.51.100.25', 'Web edge',          []),
    ('192.0.2.50',    'Old VPS (retired)', [
        {'name': 'Spamhaus ZEN', 'zone': 'zen.spamhaus.org',
         'codes': ['127.0.0.4'],
         'reason': 'https://check.spamhaus.org/query/ip/192.0.2.50'},
        {'name': 'SpamCop', 'zone': 'bl.spamcop.net',
         'codes': ['127.0.0.2'],
         'reason': 'Blocked - see https://www.spamcop.net/bl.shtml?192.0.2.50'},
    ]),
]


def _rep_id(ip):
    return 'iprep_' + _stable_hex('iprep', ip)


def build_ip_reputation_targets() -> dict:
    return {_rep_id(ip): {'ip': ip, 'label': lbl} for ip, lbl, _l in _REP_IPS}


def build_ip_reputation_results() -> dict:
    # `ok` is part of check_ip's return and means "every zone answered", which
    # is how a partial check is kept distinct from a clean one. It was missing.
    return {_rep_id(ip): {'ip': ip, 'listed_count': len(listed),
                          'listed_on': listed, 'errors': {}, 'ok': True,
                          'error': '', 'checked_at': now() - 1800}
            for ip, _lbl, listed in _REP_IPS}


_RESOLVER_NAMES = [
    # (name, type, label, healthy, down)
    ('example.com',      'A', 'Primary site',       True,  False),
    ('lab.local',        'A', 'Internal zone',      True,  False),
    ('retired.example',  'A', 'Decommissioned host', False, True),
]


def _rslv_id(name, rtype):
    return 'rslv_' + _stable_hex('rslv', name, rtype)


def build_resolver_health_targets() -> dict:
    return {_rslv_id(n, t): {'name': n, 'type': t, 'label': lbl}
            for n, t, lbl, _h, _d in _RESOLVER_NAMES}


def build_resolver_health_results() -> dict:
    out = {}
    pub = [('Cloudflare', '1.1.1.1'), ('Google', '8.8.8.8'), ('Quad9', '9.9.9.9')]
    for name, rtype, _lbl, healthy, down in _RESOLVER_NAMES:
        tid = _rslv_id(name, rtype)
        per = []
        for rname, rip in pub:
            if healthy:
                per.append({'resolver': rname, 'ip': rip, 'status': 'ok',
                            'error': '', 'latency_ms': _seeded_random('rslv', name, rip).randint(8, 40),
                            'answers': ['203.0.113.7']})
            else:
                per.append({'resolver': rname, 'ip': rip, 'status': 'nxdomain',
                            'error': 'NXDOMAIN', 'latency_ms': 0, 'answers': []})
        total = len(per)
        ok_count = total if healthy else 0
        lat = [p['latency_ms'] for p in per if p['latency_ms']]
        out[tid] = {
            'healthy': healthy, 'down': down,
            'ok_count': ok_count, 'total': total,
            'nxdomain_count': 0 if healthy else total,
            'fail_count': 0 if healthy else total,
            'latency_ms': round(sum(lat) / len(lat)) if lat else 0,
            'max_latency_ms': max(lat) if lat else 0,
            # RESOLVER_HEALTH_INTERVAL is 15 minutes and the sweep re-checks
            # anything older, so a 900s-old check is due the instant the demo
            # boots — it re-resolved the .lab names for real and replaced these
            # curated verdicts. Unlike integrations/monitors there is no config
            # marker to stamp here: the cadence is per-target `checked_at`.
            'per_resolver': per, 'checked_at': now() - 120}
    return out


# ════════════════════════════════════════════════════════════════════════════
# v5.1–v5.6 subsystems — seeded so the demo shows the newer opt-in features
# populated instead of an empty "not configured" page: helpdesk tickets +
# contacts, Knowledge Base, provisioning blueprints, billing / time-tracking,
# WG Access, schedule, calendar, DMARC reports, alert tuning, custom app
# catalog, scan schedules, SCAP. All reference the existing demo devices /
# sites / users. Every enable flag lives in build_config().
# ════════════════════════════════════════════════════════════════════════════

def _demo_dev_names() -> dict:
    """{device_id: display name} for the seeded fleet (denormalised into records)."""
    return {did: d.get('name', did) for did, d in build_devices().items()}


# ─── v5.3.0: Helpdesk tickets + contacts ─────────────────────────────────────

def build_tickets() -> dict:
    """Helpdesk tickets (viewer-visible). A realistic spread of incident/
    request/change across priorities + lifecycle states, some linked to
    devices, one parent with a sub-ticket, threaded messages."""
    names = _demo_dev_names()

    def _msg(author, body, direction='note', channel='web', hours_ago=0):
        return {'ts': now() - 3600 * hours_ago, 'author': author, 'body': body,
                'channel': channel, 'direction': direction}

    def _tk(seq, subject, typ, status, prio, dev, group, assignee,
            created_days, updated_hours, messages, **extra):
        did = dev or ''
        return {
            'id': _stable_id('ticket', seq),
            'number': 900000 + seq,
            'subject': subject,
            'type': typ,
            'status': status,
            'priority': prio,
            'device_id': did,
            'device_name': names.get(did, ''),
            'alert_id': extra.get('alert_id', ''),
            'alertid': extra.get('alertid', ''),
            'to_email': extra.get('to_email', ''),
            'affected_devices': ([did] if did else []) + extra.get('also', []),
            'parent': extra.get('parent', ''),
            'group': group,
            'assignee': assignee,
            'created_by': extra.get('created_by', 'alice'),
            'created_at': now() - 86400 * created_days,
            'updated_at': now() - 3600 * updated_hours,
            'new_reply': extra.get('new_reply', False),
            'messages': messages,
        }

    tickets = [
        _tk(1, 'Nextcloud slow for external users', 'incident', 'ongoing', 2,
            'nc01', 'Infrastructure', 'alice', 3, 5, [
                _msg('email', 'Uploads to the shared folder time out from home.',
                     'in', 'email', 72),
                _msg('alice', 'Confirmed high php-fpm latency; checking the reverse proxy.',
                     'note', 'web', 30),
                _msg('alice', "We've raised the php-fpm worker count — please retry and let us know.",
                     'out', 'email', 5),
            ], to_email='ops@acme-hosting.example', created_by='email'),
        _tk(2, 'Add a read-only VPN account for the auditor', 'request',
            'pending_customer', 3, None, 'Sales', 'bob', 6, 20, [
                _msg('bob', 'Auditor needs read-only reach to the Frankfurt DC subnet only.',
                     'note'),
                _msg('bob', 'Sent the WireGuard config + QR to the auditor; awaiting confirmation.',
                     'out', 'email', 20),
            ], to_email='auditor@client.example'),
        _tk(3, 'Quarterly kernel + package maintenance window', 'change',
            'pending_internal', 3, 'pmx01', 'Infrastructure', 'alice', 2, 8, [
                _msg('alice', 'Change request: patch + reboot the Proxmox host during the '
                     'Sun 02:00–04:00 window. Guests live-migrate first.', 'note'),
                _msg('bob', 'Approved. Snapshot the critical guests before the reboot.',
                     'note', 'web', 8),
            ], also=['tnas']),
        _tk(4, 'TrueNAS SMART warning on da3', 'incident', 'ongoing', 1,
            'tnas', 'Infrastructure', 'alice', 1, 2, [
                _msg('alice', 'da3 reporting reallocated sectors climbing. RMA the disk; '
                     'pool is still redundant (raidz2).', 'note'),
            ], new_reply=False),
        _tk(5, 'Jellyfin transcoding stutters on 4K', 'incident', 'resolved', 3,
            'jf01', 'Support', 'bob', 9, 96, [
                _msg('email', '4K films buffer every few minutes on the living-room TV.',
                     'in', 'email', 216),
                _msg('bob', 'Enabled NVENC hardware transcoding + bumped the cache.',
                     'out', 'email', 100),
                _msg('email', 'Perfect now, thanks!', 'in', 'email', 96),
            ], to_email='family@home.example', created_by='email'),
        _tk(6, 'Onboard new marketing laptop', 'request', 'closed', 4, None,
            'Sales', 'bob', 20, 300, [
                _msg('bob', 'Imaged, enrolled the agent, joined the office Wi-Fi VLAN.',
                     'note'),
            ]),
        # Parent change with a sub-ticket (child references parent id).
        _tk(7, 'Migrate web tier to the London edge', 'change', 'ongoing', 2,
            'ng01', 'Infrastructure', 'alice', 5, 12, [
                _msg('alice', 'Umbrella change for the edge cutover. Sub-tasks track '
                     'DNS, TLS and the reverse-proxy config.', 'note'),
            ], also=['jf01', 'nc01']),
        _tk(8, 'Cut over DNS + propagate for the edge move', 'change',
            'pending_internal', 2, 'pi1', 'Infrastructure', 'alice', 4, 12, [
                _msg('alice', 'Lower the TTLs 24h ahead, then flip the A/AAAA records.',
                     'note'),
            ], parent=_stable_id('ticket', 7)),
    ]
    return {'tickets': tickets, 'ticket_seq': len(tickets),
            'imap_last_uid': 0, 'imap_last_fetch': 0}


def build_contacts() -> dict:
    """Internal contacts directory (viewer-visible; admin-mutate)."""
    def _ct(seq, name, role, company, email, phone, notes, created_days,
            site='', portal_enabled=False):
        c = {'id': _stable_id('contact', seq), 'name': name, 'role': role,
             'company': company, 'email': email, 'phone': phone, 'notes': notes,
             'created_at': now() - 86400 * created_days,
             'updated_at': now() - 86400 * max(0, created_days - 2)}
        # v6.1.0 coverage fill: customer portal access — magic-link auth only
        # (no password field), gated on portal_enabled + a matching site.
        if site or portal_enabled:
            c['site'] = site
            c['portal_enabled'] = portal_enabled
        return c
    contacts = [
        _ct(1, 'Mette Sørensen', 'Account manager', 'Acme Hosting ApS',
            'mette@acme-hosting.example', '+45 20 12 34 56',
            'Primary contact for the HQ-Copenhagen site. Escalate P1s here first.', 60,
            site=SITE_HQ, portal_enabled=True),
        _ct(2, 'Priya Nair', 'DC operations lead', 'FrankfurtColo GmbH',
            'priya@fra-colo.example', '+49 69 1234 5678',
            'Frankfurt remote-hands + smart-hands. 24/7 NOC line.', 45),
        _ct(3, 'Tom Fletcher', 'ISP escalation', 'NorthLink Telecom',
            'noc@northlink.example', '+44 20 7946 0000',
            'Transit + BGP peering issues for the London edge.', 30),
        _ct(4, 'Datera RMA desk', 'Hardware RMA', 'Datera Storage',
            'rma@datera.example', '+31 20 555 0100',
            'Disk / controller RMAs for the TrueNAS array.', 20),
    ]
    return {'contacts': contacts}


# ─── v5.6.0: Knowledge base ──────────────────────────────────────────────────

def build_kb() -> dict:
    """Operator-authored KB articles (viewer-read; also a RAG source)."""
    def _kb(seq, title, category, tags, body, pinned=False, linked=None,
            author='alice', created_days=40):
        return {'id': 'kb_' + _stable_hex('kb', seq, nbytes=3)[:5],
                'title': title, 'category': category, 'tags': tags, 'body': body,
                'pinned': pinned, 'linked_devices': linked or [], 'author': author,
                'created_at': now() - 86400 * created_days,
                'updated_at': now() - 86400 * max(0, created_days - 3)}
    articles = [
        _kb(1, 'Fleet onboarding checklist', 'SOPs/Onboarding',
            ['onboarding', 'agent', 'checklist'],
            '## New host onboarding\n\n1. Install the agent: run the one-liner from '
            '**Settings → Install**.\n2. Approve the enrolment PIN.\n3. Assign a '
            '**group** and **tags** (site, role).\n4. Set metric thresholds if it '
            'differs from the group default.\n5. Add it to the right **drift profile**.\n',
            pinned=True, created_days=50),
        _kb(2, 'Proxmox host patch + reboot runbook', 'Runbooks/Virtualization',
            ['proxmox', 'patching', 'maintenance'],
            '## Patch window\n\n1. Snapshot critical guests.\n2. `qm migrate` HA guests '
            'to another node (or shut them down cleanly).\n3. `apt update && apt '
            'full-upgrade`.\n4. Reboot; confirm all guests auto-start.\n5. Verify the '
            'Ceph/ZFS pool is healthy before clearing the maintenance window.\n',
            linked=['pmx01'], created_days=35),
        _kb(3, 'TrueNAS disk RMA procedure', 'Runbooks/Storage',
            ['truenas', 'zfs', 'disk', 'rma'],
            '## Replacing a failed disk\n\n1. Identify the disk: **Storage → Disks** '
            '(match the serial from the SMART alert).\n2. Offline it: `zpool offline '
            'tank <disk>`.\n3. Physically swap, then `zpool replace tank <old> <new>`.\n'
            '4. Watch resilver to 100%.\n5. File the RMA with the Datera RMA desk.\n',
            linked=['tnas'], created_days=25),
        _kb(4, 'Incident severity + SLA matrix', 'SOPs/Support',
            ['sla', 'incident', 'priority'],
            '## Priorities\n\n| Priority | Example | First response |\n|---|---|---|\n'
            '| P1 | Site/service down | 1 hour |\n| P2 | Degraded, workaround exists | '
            '4 hours |\n| P3 | Minor / single user | 1 business day |\n| P4 | Request / '
            'cosmetic | 3 business days |\n', pinned=True, created_days=48),
        _kb(5, 'Restoring from an encrypted backup', 'Runbooks/Backup',
            ['backup', 'restore', 'dr'],
            '## Disaster recovery\n\n1. Fetch the latest `remotepower_data_*.tar.gz.enc` '
            'from off-host storage.\n2. Decrypt with the passphrase from the vault '
            '(`RP_BACKUP_PASSPHRASE`).\n3. Stop the server, restore the data dir, '
            '`systemctl start`.\n4. Run **restore-verify** and confirm host count + '
            'last-seen look right.\n', author='bob', created_days=18),
    ]
    return {'articles': articles}


# ─── v5.6.0: Provisioning blueprints ─────────────────────────────────────────

def build_blueprints() -> dict:
    """Provisioning blueprint catalog (terraform / cloud-init / ansible / ipxe)."""
    def _bp(seq, name, folder, kind, content, variables, created_days=30,
            author='alice'):
        return {'id': _stable_id('blueprint', seq), 'name': name, 'folder': folder,
                'kind': kind, 'content': content, 'variables': variables,
                'created': now() - 86400 * created_days,
                'updated': now() - 86400 * max(0, created_days - 4),
                'created_by': author}
    blueprints = [
        _bp(1, 'Proxmox LXC — Debian base', 'Infra/Proxmox', 'terraform',
            'variable "hostname" { default = "ct-new" }\n'
            'variable "cores"    { default = 2 }\n'
            'resource "proxmox_lxc" "ct" {\n'
            '  hostname    = var.hostname\n'
            '  ostemplate  = "local:vztmpl/debian-12-standard_amd64.tar.zst"\n'
            '  cores       = var.cores\n'
            '  memory      = 2048\n'
            '  rootfs { storage = "local-lvm"  size = "16G" }\n'
            '  network { name = "eth0"  bridge = "vmbr0"  ip = "dhcp" }\n}\n',
            [{'name': 'hostname', 'label': 'Container hostname', 'default': 'ct-new',
              'secret': False},
             {'name': 'cores', 'label': 'vCPU cores', 'default': '2', 'secret': False}],
            created_days=40),
        _bp(2, 'Cloud-init — enrol RemotePower agent', 'Onboarding', 'cloud-init',
            '#cloud-config\n'
            'package_update: true\n'
            'packages: [curl, ca-certificates]\n'
            'runcmd:\n'
            '  - curl -fsSL ${rp_server_url}/install | sh -s -- agent \\\n'
            '      --server ${rp_server_url} --name ${rp_device_name}\n',
            [{'name': 'rp_device_name', 'label': 'Host name', 'default': '',
              'secret': False}], created_days=32),
        _bp(3, 'Ansible — baseline hardening', 'Config/Ansible', 'ansible',
            '---\n- hosts: all\n  become: true\n  vars:\n'
            '    ssh_port: ${ssh_port}\n  tasks:\n'
            '    - name: Install fail2ban + unattended-upgrades\n'
            '      apt: { name: [fail2ban, unattended-upgrades], state: present }\n'
            '    - name: Harden sshd (no root, key-only)\n'
            '      lineinfile:\n        path: /etc/ssh/sshd_config\n'
            '        regexp: "^#?PermitRootLogin"\n        line: "PermitRootLogin no"\n',
            [{'name': 'ssh_port', 'label': 'SSH port', 'default': '22',
              'secret': False}], created_days=28),
        _bp(4, 'iPXE — netboot Debian installer', 'Infra/Netboot', 'ipxe',
            '#!ipxe\n'
            'set base http://${rp_server_host}/netboot/debian\n'
            'kernel ${base}/linux\n'
            'initrd ${base}/initrd.gz\n'
            'imgargs linux auto=true priority=critical\n'
            'boot\n',
            [], created_days=22),
        _bp(5, 'Terraform — Cloudflare DNS record', 'Infra/DNS', 'terraform',
            'variable "record"  { default = "app" }\n'
            'variable "cf_token" { default = "" }\n'
            'provider "cloudflare" { api_token = var.cf_token }\n'
            'resource "cloudflare_record" "r" {\n'
            '  zone_id = data.cloudflare_zone.z.id\n'
            '  name    = var.record\n  type = "A"\n  value = "203.0.113.10"\n'
            '  proxied = true\n}\n',
            [{'name': 'record', 'label': 'Record name', 'default': 'app',
              'secret': False},
             {'name': 'cf_token', 'label': 'Cloudflare API token', 'default': '',
              'secret': True}], created_days=15),
    ]
    return {'blueprints': blueprints}


# ─── v5.4.0: Billing / time-tracking ─────────────────────────────────────────

def build_time_entries() -> dict:
    """Time ledger — billable (customer) + internal hours across the team."""
    names = _demo_dev_names()
    inv1 = _stable_id('invoice', 1)     # entries locked into the 'paid' invoice

    def _te(seq, days_ago, user, hours, billable, site, dev='', ticket_seq=None,
            category='', rate_name='', note='', locked=False, invoice_id=''):
        return {
            'id': _stable_id('timeentry', seq),
            'number': seq,
            'date': _iso_in_days(-days_ago),
            'user': user,
            'hours': hours,
            'billable': billable,
            'site_id': site if billable else '',
            'device_id': dev,
            'device_name': names.get(dev, ''),
            'tag': '',
            'ticket_id': _stable_id('ticket', ticket_seq) if ticket_seq else '',
            'ticket_number': str(900000 + ticket_seq) if ticket_seq else '',
            'category': category if not billable else '',
            'rate_name': rate_name,
            'note': note,
            'invoice_id': invoice_id,
            'locked': locked,
            'created_at': now() - 86400 * days_ago,
            'updated_at': now() - 86400 * days_ago,
        }
    entries = [
        # Locked into the paid invoice (last month, HQ).
        _te(1, 34, 'alice', 3.0, True, SITE_HQ, 'nc01', 1, rate_name='Standard',
            note='Investigated + fixed Nextcloud reverse-proxy latency', locked=True,
            invoice_id=inv1),
        _te(2, 33, 'bob', 2.5, True, SITE_HQ, 'pi1', rate_name='Standard',
            note='DNS TTL lowering ahead of the edge cutover', locked=True,
            invoice_id=inv1),
        _te(3, 32, 'alice', 4.0, True, SITE_HQ, 'pmx01', 3, rate_name='After-hours',
            note='Out-of-hours patch window on the Proxmox host', locked=True,
            invoice_id=inv1),
        # This month — open, billable.
        _te(4, 9, 'alice', 2.0, True, SITE_DC, 'tnas', 4, rate_name='Standard',
            note='TrueNAS SMART triage + RMA paperwork'),
        _te(5, 7, 'bob', 5.0, True, SITE_EDGE, 'ng01', 7, rate_name='Project',
            note='Edge migration — reverse-proxy + TLS config'),
        _te(6, 5, 'bob', 3.0, True, SITE_EDGE, 'jf01', 5, rate_name='Standard',
            note='Jellyfin NVENC transcoding fix'),
        _te(7, 3, 'alice', 1.5, True, SITE_DC, 'pmx01', rate_name='Standard',
            note='Guest live-migration + snapshot verification'),
        _te(8, 2, 'bob', 4.0, True, SITE_EDGE, 'nc01', 7, rate_name='Project',
            note='Edge cutover rehearsal'),
        # Internal / non-billable.
        _te(9, 8, 'alice', 2.0, False, '', category='meeting',
            note='Weekly ops sync + capacity planning'),
        _te(10, 6, 'bob', 1.0, False, '', category='education',
            note='WireGuard hardening reading'),
        _te(11, 4, 'alice', 1.5, False, '', category='internal',
            note='Demo environment upkeep'),
        _te(12, 1, 'bob', 0.5, False, '', category='admin',
            note='Timesheet + invoice review'),
        # Dated today. The Timesheet opens on the current week, so a demo whose newest entry was a day old showed an empty page on
        # a Monday, until the week before was opened.
        _te(13, 0, 'alice', 1.0, True, SITE_HQ, 'ng01', rate_name='Standard',
            note='Checked the reverse-proxy certificate renewal'),
    ]
    return {'entries': entries, 'seq': len(entries)}


def build_billing() -> dict:
    """Rate card + per-site billing config (currency, VAT, recurring fees)."""
    return {
        'currency': 'EUR',
        'default_rate': 110.0,
        'default_vat': 25.0,                    # Danish VAT
        'invoice_prefix': 'INV-',
        'rate_card': [
            {'name': 'Standard',    'rate': 110.0},
            {'name': 'After-hours', 'rate': 165.0},
            {'name': 'Project',     'rate': 130.0},
        ],
        'sites': {
            SITE_HQ: {
                'default_rate': 110.0, 'vat': 25.0,
                'billing_contact': 'mette@acme-hosting.example',
                'billing_address': 'Acme Hosting ApS\nRådhuspladsen 1\n1550 København',
                'recurring': [
                    {'id': _stable_id('fee', 1), 'label': 'Managed-fleet retainer',
                     'kind': 'service', 'amount': 750.0, 'qty': 1.0,
                     'cadence': 'monthly', 'active': True},
                    {'id': _stable_id('fee', 2), 'label': 'Backup storage (per TB)',
                     'kind': 'operation', 'amount': 12.0, 'qty': 8.0,
                     'cadence': 'monthly', 'active': True},
                ],
            },
            SITE_DC: {
                'default_rate': 120.0, 'vat': 19.0,     # German VAT
                'billing_contact': 'priya@fra-colo.example',
                'billing_address': 'FrankfurtColo GmbH\nKleyerstraße 90\n60326 Frankfurt',
                'recurring': [
                    {'id': _stable_id('fee', 3), 'label': 'Rack + power (½ rack)',
                     'kind': 'service', 'amount': 480.0, 'qty': 1.0,
                     'cadence': 'monthly', 'active': True},
                ],
            },
            SITE_EDGE: {
                'default_rate': 130.0, 'vat': 20.0,     # UK VAT
                'billing_contact': 'noc@northlink.example',
                'billing_address': 'Edge - London\n10 Techspace\nEC2A 4NE London',
                'recurring': [
                    {'id': _stable_id('fee', 4), 'label': 'Managed transit',
                     'kind': 'license', 'amount': 220.0, 'qty': 1.0,
                     'cadence': 'monthly', 'active': True},
                ],
            },
        },
    }


def build_invoices() -> dict:
    """Issued invoices across the draft → sent → paid lifecycle."""
    def _li(kind, label, qty, unit):
        return {'kind': kind, 'label': label, 'qty': qty, 'unit': unit,
                'amount': round(qty * unit, 2)}

    def _inv(seq, site, status, vat, line_items, from_days, to_days,
             issued_days, snapshot_ids=None, notes=''):
        subtotal = round(sum(li['amount'] for li in line_items), 2)
        vat_amount = round(subtotal * vat / 100, 2)
        return {
            'id': _stable_id('invoice', seq),
            'number': f'INV-{seq:05d}',
            'site_id': site,
            'period': {'from': _iso_in_days(-from_days), 'to': _iso_in_days(-to_days)},
            'status': status,
            'currency': 'EUR',
            'vat_rate': vat,
            'line_items': line_items,
            'snapshot_entry_ids': snapshot_ids or [],
            'subtotal': subtotal,
            'vat_amount': vat_amount,
            'total': round(subtotal + vat_amount, 2),
            'issued_at': now() - 86400 * issued_days,
            'created_by': 'alice',
            'notes': notes,
        }
    invoices = [
        # Paid — last month's HQ work (the three locked time entries + retainer).
        _inv(1, SITE_HQ, 'paid', 25.0, [
            _li('hours', 'Billable hours — Standard', 5.5, 110.0),
            _li('hours', 'Billable hours — After-hours', 4.0, 165.0),
            _li('service', 'Managed-fleet retainer', 1.0, 750.0),
            _li('operation', 'Backup storage (per TB)', 8.0, 12.0),
        ], from_days=61, to_days=32, issued_days=30, notes='Paid via bank transfer.',
            snapshot_ids=[_stable_id('timeentry', 1), _stable_id('timeentry', 2),
                          _stable_id('timeentry', 3)]),
        # Sent — Frankfurt DC, awaiting payment.
        _inv(2, SITE_DC, 'sent', 19.0, [
            _li('hours', 'Billable hours — Standard', 3.5, 120.0),
            _li('service', 'Rack + power (½ rack)', 1.0, 480.0),
        ], from_days=30, to_days=1, issued_days=3),
        # Draft — London edge migration in progress.
        _inv(3, SITE_EDGE, 'draft', 20.0, [
            _li('hours', 'Billable hours — Project', 9.0, 130.0),
            _li('hours', 'Billable hours — Standard', 3.0, 130.0),
            _li('license', 'Managed transit', 1.0, 220.0),
        ], from_days=14, to_days=0, issued_days=0, notes='Draft — edge cutover ongoing.'),
    ]
    return {'invoices': invoices, 'invoice_seq': len(invoices)}


def build_timesheet_watch() -> dict:
    """Timesheet visibility grants (a lead who can view a teammate's hours)."""
    return {'grants': [
        {'id': _stable_id('tswatch', 1), 'watcher': 'bob', 'scope': 'user',
         'value': 'alice', 'created': now() - 86400 * 40, 'created_by': 'alice'},
    ]}


# ─── v5.2.0: WG Access (WireGuard road-warrior VPN) ──────────────────────────

def build_vpn() -> dict:
    """WG Access tunnels + clients (Admin → WG Access)."""
    hub = 'vpn.example.com'
    t1 = {
        'id': _stable_id('wgtunnel', 1), 'name': 'Staff — full tunnel',
        'iface': 'rpwg0', 'listen_port': 51820, 'pool': '10.7.0.0/24',
        'endpoint': f'{hub}:51820', 'dns': '10.0.0.2',
        'hub_pubkey': _stable_id('wgpub', 'hub1', length=43) + '=',
        'allow_internet': True, 'reach_scope_type': 'all', 'reach_scope_value': '',
        'enabled': True, 'expires_at': None, 'created_by': 'alice',
        'created_at': now() - 86400 * 40,
        'clients': [
            {'id': _stable_id('wgclient', 1), 'name': 'alice-laptop',
             'pubkey': _stable_id('wgpub', 'c1', length=43) + '=',
             'address': '10.7.0.2/32', 'enabled': True, 'expires_at': None,
             'created_by': 'alice', 'created_at': now() - 86400 * 38,
             'last_handshake': now() - 340, 'rx_bytes': 184_320_512,
             'tx_bytes': 42_115_003, 'endpoint': '203.0.113.44:51012'},
            {'id': _stable_id('wgclient', 2), 'name': 'bob-phone',
             'pubkey': _stable_id('wgpub', 'c2', length=43) + '=',
             'address': '10.7.0.3/32', 'enabled': True, 'expires_at': None,
             'created_by': 'bob', 'created_at': now() - 86400 * 30,
             'last_handshake': now() - 7200, 'rx_bytes': 9_115_002,
             'tx_bytes': 3_004_881, 'endpoint': '198.51.100.7:44210'},
        ],
    }
    t2 = {
        'id': _stable_id('wgtunnel', 2), 'name': 'Auditor — Frankfurt DC only',
        'iface': 'rpwg1', 'listen_port': 51821, 'pool': '10.7.1.0/24',
        'endpoint': f'{hub}:51821', 'dns': '',
        'hub_pubkey': _stable_id('wgpub', 'hub2', length=43) + '=',
        'allow_internet': False, 'reach_scope_type': 'site',
        'reach_scope_value': SITE_DC, 'enabled': True,
        'expires_at': now() + 86400 * 14, 'created_by': 'bob',
        'created_at': now() - 86400 * 6,
        'clients': [
            {'id': _stable_id('wgclient', 3), 'name': 'auditor-laptop',
             'pubkey': _stable_id('wgpub', 'c3', length=43) + '=',
             'address': '10.7.1.2/32', 'enabled': True,
             'expires_at': now() + 86400 * 14, 'created_by': 'bob',
             'created_at': now() - 86400 * 6, 'last_handshake': 0,
             'rx_bytes': 0, 'tx_bytes': 0, 'endpoint': ''},
        ],
    }
    return {'tunnels': [t1, t2]}


# ─── Scheduled jobs / maintenance calendar ───────────────────────────────────

def build_schedule() -> dict:
    """Scheduled power/patch actions (Schedule page)."""
    names = _demo_dev_names()

    def _job(seq, dev, command, run_at=None, cron=None, actor='alice'):
        return {'id': _stable_hex('schedjob', seq), 'device_id': dev,
                'device_name': names.get(dev, ''), 'command': command,
                'run_at': run_at, 'cron': cron, 'actor': actor,
                'created': now() - 86400 * 12, 'recurring': cron is not None}
    jobs = [
        _job(1, 'pmx01', 'upgrade_packages', cron='0 3 * * 0'),      # Sun 03:00
        _job(2, 'tnas', 'reboot', run_at=now() + 86400 * 3 + 3600),  # one-shot
        _job(3, 'ng01', 'upgrade_packages', cron='30 2 * * 1'),      # Mon 02:30
        _job(4, 'jf01', 'reboot', cron='0 5 1 * *', actor='bob'),    # 1st of month
    ]
    return {'jobs': jobs}


def build_calendar() -> dict:
    """Maintenance / events calendar."""
    def _ev(seq, title, desc, start_days, dur_hours, color, recur='none',
            all_day=False, author='alice'):
        start = datetime.datetime.now() + datetime.timedelta(days=start_days)
        end = start + datetime.timedelta(hours=dur_hours)
        return {'id': _stable_hex('calevt', seq), 'title': title,
                'description': desc, 'start': start.replace(microsecond=0).isoformat(),
                'end': end.replace(microsecond=0).isoformat(), 'all_day': all_day,
                'color': color, 'recur': recur, 'created_by': author,
                'created_at': now() - 86400 * 10}
    events = [
        _ev(1, 'Proxmox patch window', 'Patch + reboot pmx01; guests migrate first.',
            3, 2, 'red'),
        _ev(2, 'Edge cutover — London', 'DNS flip + reverse-proxy move to ng01.',
            5, 4, 'blue', author='bob'),
        _ev(3, 'Quarterly DR restore test', 'Restore-verify from the latest encrypted backup.',
            14, 3, 'green'),
        _ev(4, 'Certificate renewals due', 'ACME renew sweep for public endpoints.',
            21, 0, 'orange', all_day=True),
        _ev(5, 'Monthly maintenance', 'Rolling reboots + firmware review.',
            30, 6, 'purple', recur='monthly'),
    ]
    return {'events': events}


# ─── DMARC aggregate reports (targets/results already seeded) ────────────────

def build_dmarc_reports() -> dict:
    """Ingested DMARC RUA aggregate reports + per-source pass/fail rollup."""
    reports = [
        {'org_name': 'google.com', 'domain': 'acme-hosting.example',
         'report_id': _stable_hex('dmarc', 'g1'), 'policy': 'quarantine',
         'date_begin': now() - 86400 * 2, 'date_end': now() - 86400,
         'summary': {'pass': 1284, 'fail': 12}, 'received_at': now() - 86400},
        {'org_name': 'Microsoft Corporation', 'domain': 'acme-hosting.example',
         'report_id': _stable_hex('dmarc', 'm1'), 'policy': 'quarantine',
         'date_begin': now() - 86400 * 3, 'date_end': now() - 86400 * 2,
         'summary': {'pass': 642, 'fail': 3}, 'received_at': now() - 86400 * 2},
        {'org_name': 'Yahoo', 'domain': 'acme-hosting.example',
         'report_id': _stable_hex('dmarc', 'y1'), 'policy': 'none',
         'date_begin': now() - 86400 * 4, 'date_end': now() - 86400 * 3,
         'summary': {'pass': 96, 'fail': 1}, 'received_at': now() - 86400 * 3},
    ]
    sources = {
        '203.0.113.10': {'pass': 1980, 'fail': 0,
                         'domains': ['acme-hosting.example'], 'last_seen': now() - 86400},
        '198.51.100.25': {'pass': 42, 'fail': 15,
                          'domains': ['acme-hosting.example'], 'last_seen': now() - 86400 * 2},
    }
    return {'reports': reports, 'sources': sources,
            'mailbox': {'checked_at': now() - 3600, 'error': '', 'messages': 3,
                        'unseen': 0},
            'last_uid': 128, 'last_fetch': now() - 3600, 'updated': now() - 3600}


# ─── v5.6.0: Alert mutes (Monitoring → Tuning) ───────────────────────────────

def build_alert_mutes() -> dict:
    """Per-(device,event) alert mutes shown on the Tuning page."""
    names = _demo_dev_names()

    def _mute(seq, dev, event, days_ago, actor='alice'):
        return {'id': _stable_id('mute', seq), 'device_id': dev,
                'device_name': names.get(dev, ''), 'event': event,
                'created': now() - 86400 * days_ago, 'created_by': actor}
    return {'mutes': [
        _mute(1, 'jf01', 'container_stopped', 6),      # known-noisy transcoder restarts
        _mute(2, 'ap02', 'device_offline', 3, 'bob'),  # AP on a switched-off timer
        # v6.4.2: a per-CONTAINER mute — one noisy workload silenced without
        # silencing its host. Renders as a muted row in the Containers drawer
        # and as "container · <name>" in the Tuning mute list.
        {'id': _stable_id('mute', 3), 'device_id': 'nc01',
         'device_name': names.get('nc01', ''), 'event': '',
         'container': 'nextcloud-cache',
         'created': now() - 86400 * 2, 'created_by': 'alice'},
    ]}


# ─── v5.1.0: Custom app-catalog templates ────────────────────────────────────

def build_app_catalog_custom() -> dict:
    """Operator-added compose templates alongside the built-in catalog."""
    def _app(slug, name, category, desc, port, yaml):
        return {'id': slug, 'name': name, 'category': category,
                'description': desc, 'port': port, 'yaml': yaml}
    return {
        'uptime-kuma': _app('uptime-kuma', 'Uptime Kuma', 'Custom',
            'Self-hosted status/uptime monitor.', 3001,
            'services:\n  uptime-kuma:\n    image: louislam/uptime-kuma:1\n'
            '    volumes: [uptime-kuma:/app/data]\n    ports: ["3001:3001"]\n'
            '    restart: unless-stopped\nvolumes:\n  uptime-kuma:\n'),
        'linkding': _app('linkding', 'Linkding', 'Custom',
            'Minimal self-hosted bookmark manager.', 9090,
            'services:\n  linkding:\n    image: sissbruecker/linkding:latest\n'
            '    ports: ["9090:9090"]\n    volumes: [linkding:/etc/linkding/data]\n'
            '    restart: unless-stopped\nvolumes:\n  linkding:\n'),
    }


# ─── Scheduled security scans ────────────────────────────────────────────────

def build_scan_schedules() -> dict:
    """Recurring security-scan schedules (Scans view)."""
    names = _demo_dev_names()

    def _sch(seq, name, dev, tool, profile, intensity, cron, last_days, next_days):
        return {'id': _stable_hex('scansched', seq), 'name': name, 'device_id': dev,
                'device_name': names.get(dev, ''),
                'scan_target_id': _stable_id('scantarget', dev),
                'tool': tool, 'profile': profile, 'intensity': intensity,
                'satellite_id': '', 'cron': cron, 'enabled': True,
                'created': now() - 86400 * 30, 'actor': 'alice',
                'last_run': now() - 86400 * last_days, 'next_run': now() + 86400 * next_days}
    return {
        _stable_hex('scansched', 1): _sch(1, 'Weekly edge web scan', 'ng01',
            'nuclei', 'active', 'balanced', '0 4 * * 1', 3, 4),
        _stable_hex('scansched', 2): _sch(2, 'Monthly perimeter nmap', 'fw01',
            'nmap', 'host', 'thorough', '0 2 1 * *', 12, 18),
    }


# ─── OpenSCAP compliance (per-host detail; history already seeded) ───────────

def build_scap() -> dict:
    """Per-device OpenSCAP results backing the Compliance page detail cards."""
    def _rec(dev, profile, score, npass, nfail, failed, days_ago=2):
        return {'ts': now() - 86400 * days_ago, 'profile': profile, 'available': True,
                'reason': '', 'datastream': 'ssg-debian12-ds.xml',
                'available_profiles': ['cis', 'standard', 'pci-dss'],
                'score': score, 'counts': {'pass': npass, 'fail': nfail},
                'pass': npass, 'fail': nfail, 'failed_rules': failed,
                'has_report': True, 'report_ts': now() - 86400 * days_ago,
                'report_bytes': 148_221}
    return {
        'ng01': _rec('ng01', 'cis', 82.4, 176, 38, [
            {'id': 'xccdf_org.ssgproject.content_rule_sshd_disable_root_login',
             'severity': 'high'},
            {'id': 'xccdf_org.ssgproject.content_rule_package_aide_installed',
             'severity': 'medium'}]),
        'pmx01': _rec('pmx01', 'standard', 91.0, 203, 20, [
            {'id': 'xccdf_org.ssgproject.content_rule_audit_rules_time_adjtimex',
             'severity': 'low'}], days_ago=5),
        'nc01': _rec('nc01', 'cis', 76.9, 165, 49, [
            {'id': 'xccdf_org.ssgproject.content_rule_mount_option_tmp_nodev',
             'severity': 'medium'},
            {'id': 'xccdf_org.ssgproject.content_rule_firewalld_sshd_port_enabled',
             'severity': 'high'}], days_ago=1),
    }


# ─── v6.1.0 coverage fill: previously-unseeded subsystems ───────────────────
# Every builder below has its exact on-disk shape verified against the
# handler that reads it in server/cgi-bin/api.py (noted in each docstring),
# not guessed from docs/features.md's prose.

def build_tasks() -> dict:
    """Fleet task board → tasks.json. Shape verified against
    handle_tasks_add (api.py ~52362): {"tasks": [{id,title,description,
    state,device_id,created_by,created_at,updated_at,updated_by?}]}.
    state in TASK_STATES = (upcoming, ongoing, pending, closed)."""
    plan = [
        ('Rotate Nextcloud admin credentials', 'Overdue per the CMDB rotation reminder.',
         'pending', 'nc01', 'alice', 30),
        ('Verify offsite Restic replica', 'Confirm backup.lab -> off-host copy still lands nightly.',
         'ongoing', 'bk01', 'bob', 4),
        ('Replace TrueNAS disk (RMA in progress)', 'Serial matched from the SMART alert; RMA filed with Datera.',
         'ongoing', 'tnas', 'alice', 12),
        ('Plan Proxmox host reboot window', 'Kernel upgrade pending; needs a maintenance window.',
         'upcoming', 'pmx01', 'alice', 1),
        ('Decommission backup.lab', 'Migrating to a newer box; unmonitored while mid-migration.',
         'upcoming', 'bk01', 'bob', 2),
        ('Onboard new Gitea CI runner', 'Deploy key rotated; runner registered.',
         'closed', 'gt01', 'bob', 45),
    ]
    tasks = []
    for i, (title, desc, state, dev_id, actor, days_ago) in enumerate(plan):
        created = now() - 86400 * days_ago
        t = {'id': _stable_hex('task', i, nbytes=8), 'title': title,
             'description': desc, 'state': state, 'device_id': dev_id,
             'created_by': actor, 'created_at': created, 'updated_at': created}
        if state == 'closed':
            t['updated_at'] = created + 86400 * (days_ago - 1) if days_ago > 1 else created
            t['updated_by'] = actor
        tasks.append(t)
    return {'tasks': tasks}


def build_racks() -> dict:
    """Rack elevation view → racks.json. Shape verified against
    handle_racks/handle_rack (api.py ~11010/11053): {rack_id: {name, site,
    height_u, created}}. Placement (rack_id/rack_unit/rack_height_u) lives on
    the CMDB record — see build_cmdb()."""
    return {
        RACK_DC: {'name': 'DC-Frankfurt Rack 1', 'site': SITE_DC,
                  'height_u': 42, 'created': now() - 86400 * 280},
        RACK_HQ: {'name': 'HQ-Copenhagen Rack 1', 'site': SITE_HQ,
                  'height_u': 12, 'created': now() - 86400 * 300},
    }


def build_subnets() -> dict:
    """IPAM subnets → subnets.json. Shape verified against
    handle_ipam_subnets/handle_ipam_subnet (api.py ~11191/11234):
    {subnet_id: {cidr, site, vlan, notes, reservations: {ip: label}, created}}.
    Occupancy is derived live from device/CMDB-interface IPs falling inside
    the CIDR — not stored here."""
    return {
        _stable_id('subnet', 'core-10.0.0.0-24'): {
            'cidr': '10.0.0.0/24', 'site': SITE_HQ, 'vlan': 'VLAN 1 - Core',
            'notes': 'Office network + core network gear.',
            'reservations': {'10.0.0.1': 'switch-core', '10.0.0.254': 'firewall LAN'},
            'created': now() - 86400 * 300,
        },
        _stable_id('subnet', 'services-10.0.2.0-24'): {
            'cidr': '10.0.2.0/24', 'site': SITE_EDGE, 'vlan': 'VLAN 20 - Services',
            'notes': 'App/service hosts — web, media, git, cloud.',
            'reservations': {'10.0.2.254': 'reserved - future DR host'},
            'created': now() - 86400 * 280,
        },
        _stable_id('subnet', 'infra-10.0.1.0-24'): {
            'cidr': '10.0.1.0/24', 'site': SITE_DC, 'vlan': 'VLAN 10 - Infra',
            'notes': 'Hypervisor + storage management network.',
            'reservations': {},
            'created': now() - 86400 * 280,
        },
    }


def build_device_profiles() -> dict:
    """Saved metric-threshold/monitoring bundles → device_profiles.json.
    Shape verified against handle_device_profiles (api.py ~10759). Distinct
    from the unrelated drift profiles (cfg['drift']['profiles'], ids
    dp_web/dp_db) despite the similar naming — these are a separate
    subsystem, so ids here use a different prefix on purpose."""
    return {
        _stable_id('deviceprofile', 'critical-infra'): {
            'name': 'Critical infra', 'created': now() - 86400 * 60,
            'poll_interval': 30,
            'services_watched': ['nginx', 'postgresql', 'docker'],
            # a rule is a map, as the profile editor stores it (a bare string crashed the Linux agent in 7.0.2)
            'log_watch': [{'path': '/var/log/syslog'}],
            'metric_thresholds': {
                'disk_warn_percent': 75, 'disk_crit_percent': 88,
                'mem_warn_percent': 80, 'mem_crit_percent': 92,
            },
        },
        _stable_id('deviceprofile', 'lightweight-iot'): {
            'name': 'Lightweight / IoT', 'created': now() - 86400 * 40,
            'poll_interval': 120,
            'services_watched': [],
            'metric_thresholds': {
                'mem_warn_percent': 88, 'mem_crit_percent': 97,
            },
        },
    }


def build_smart_groups() -> dict:
    """Saved dynamic device-group predicates → smart_groups.json. Shape
    verified against handle_smart_groups (api.py ~10907) + _smart_group_match
    (~4767). Keyed by lowercase name; members/evaluated_ts are normally
    server-materialized, precomputed here since the seed runs offline."""
    def _ids(pred):
        out = []
        for d in FAKE_DEVICES:
            ok = True
            if 'tag' in pred and pred['tag'] not in d['tags']:
                ok = False
            if 'group' in pred and d['group'] != pred['group']:
                ok = False
            if 'agentless' in pred and d['agentless'] != pred['agentless']:
                ok = False
            if ok:
                out.append(d['id'])
        return out
    groups = {
        'critical-infra':    {'rules': {'tag': 'critical'}},
        'agentless-network': {'rules': {'agentless': True, 'group': 'network'}},
        'backup-fleet':      {'rules': {'tag': 'backup'}},
    }
    ts = now() - 3600
    return {
        **{name: {**g, 'members': _ids(g['rules']), 'evaluated_ts': ts,
                  'created': now() - 86400 * 50}
           for name, g in groups.items()},
        '_meta': {'last_run': ts},
    }


def build_backup_state() -> dict:
    """Per-path backup freshness → backup_state.json, keyed "<device_id>:
    <path>" matching config.json['backup_monitors']. Shape verified against
    the agent-heartbeat ingest (api.py ~16131-16290)."""
    return {
        'bk01:/mnt/backup/restic-repo': {
            'ok': True, 'age_h': 2.3, 'size': 812_000_000_000,
            'size_hist': [780, 795, 801, 806, 812],
            'size_anom': False, 'verify_status': 'ok',
            'verify_output': 'restic check: no errors', 'verify_at': now() - 3600 * 20,
            'verify_tool': 'restic',
        },
        'nc01:/mnt/data/nextcloud-dump.sql.gz': {
            'ok': False, 'age_h': 41.0, 'size': 2_400_000_000,
            'size_hist': [2300, 2350, 2380, 2400],
            'size_anom': False, 'verify_status': 'unknown', 'verify_output': '',
            'verify_at': 0, 'verify_tool': '',
        },
        'tnas:/tank/backups': {
            'ok': True, 'age_h': 6.1, 'size': 6_100_000_000_000,
            'size_hist': [5800, 5900, 6000, 6050, 6100],
            'size_anom': False, 'verify_status': 'ok',
            'verify_output': 'zfs receive: resilvered clean', 'verify_at': now() - 3600 * 5,
            'verify_tool': 'auto',
            # 7.5.0: the monitor above has a restore drill; a drill that passed a day ago, so the drawer shows how old the result is.
            'drill_status': 'ok', 'drill_output': 'restored /tank/backups/latest and compared its checksum',
            'drill_at': now() - 3600 * 30, 'drill_bytes': 52_428_800,
        },
    }


def build_mailflow_state() -> dict:
    """Mail round-trip probe state → mailflow_state.json (flat dict, ONE
    probe). Shape verified against run_mailflow_if_due/_mailflow_step
    (api.py ~28298)."""
    return {'sent_ts': now() - 300, 'last_latency': 14,
            'last_ok_ts': now() - 300, 'alerted': False, 'last_tick': now() - 60}


def build_ct_watch() -> dict:
    """Certificate-Transparency watch state → ct_watch.json, keyed by domain
    (matching config.json['ct_watch_domains']). Shape verified against
    run_ct_watch_if_due (tls_ct_handlers.py ~354)."""
    return {
        'nginx.lab': {
            'seen': {_stable_hex('ct-cert', 'nginx.lab', 1, nbytes=16): now() - 86400 * 60},
            'baselined': True, 'last_check': now() - 3600 * 4, 'fail_streak': 0,
        },
    }


# The first-seen stamps of the aging store (patch_age.json), as days before the seed, for the updates a host still shows as pending: tnas has had three updates waiting for 25
# days and nginx.lab one for 3 (both hosts report them, build_devices). The security update tnas showed 10 days ago is applied (the host reports none), so the sweep has
# taken that stamp out of the aging store and filed it, with the time it cleared, in patch_done.json: _DEMO_PATCH_SEC_CLEARED.
_DEMO_PATCH_OPEN_DAYS = {'tnas': {'all_first': 25}, 'ng01': {'all_first': 3}}
_DEMO_PATCH_SEC_CLEARED = ('tnas', 10, 3)      # (host, days since the security update was first seen, days since it was cleared)


def build_patch_age() -> dict:
    """Patch-compliance SLA aging → patch_age.json. Shape verified against
    run_patch_sla_if_due/_eval_patch_sla (api.py ~28196): {device_id:
    {all_first?, sec_first?}, "_last_run", "_breaching"}.

    8.0.2: a stamp is kept only while the host still shows updates of its class as pending. The seed kept tnas's `sec_first` while the host reports no security update, so
    the first request after every seed ran the sweep, which took the stamp out and filed a pair of 10 days in the completed patches of the demo."""
    t = now()
    breaching = ['tnas']
    out = {host: {key: t - 86400 * days for key, days in stamps.items()} for host, stamps in _DEMO_PATCH_OPEN_DAYS.items()}
    out['_last_run'] = t - 3600
    out['_breaching'] = breaching
    return out


# Mean time to patch (8.0.2). Each episode is one completed patch of one host, the way the sweep files it: updates were waiting from the first check that saw them to the
# first check that saw none. (days since the updates were cleared, hours the updates of any kind waited, hours the security updates among them waited or None when the host
# does not count them apart). The security updates arrive with the rest, so when they wait less than the rest they cleared first, and a host whose package manager does not
# flag security updates (Alpine) has no security pair. The episodes of a host are apart from one another in time, and none of a host is later than the stamp the host still
# has open (tnas: 25 days, nginx.lab: 3), so that no host shows as completed what it shows as pending. Most are in the last 30 days; the older ones, 30 to 90 days back, are
# what the 90-day window adds.
_DEMO_PATCH_EPISODES = {
    'vw01':  [(2, 21, None), (9, 44, None), (16, 29, None), (23, 67, None), (29, 26, None), (38, 52, None), (51, 31, None), (66, 90, None)],
    'pi1':   [(6, 118, 40), (20, 52, 52), (45, 143, 143), (73, 71, 20)],
    'pmx01': [(13, 156, 30), (41, 170, 34), (70, 150, 28)],
    'tnas':  [(52, 96, 40)],
    'ng01':  [(17, 48, 48), (60, 72, 72)],
    'nc01':  [(11, 72, 24), (39, 120, 30)],
    'gt01':  [(8, 44, 15), (34, 168, 36)],
    'jf01':  [(24, 30, 30), (55, 100, 60)],
}


def build_patch_done() -> dict:
    """The completed patches → patch_done.json (8.0.2): {host: {'done': [[first_seen, cleared_at, kind], ...]}}, oldest first, the way run_patch_sla_if_due files them
    (`_patch_done_add`). `kind` is 'all' for an update of any kind and 'sec' for one the distribution calls a security fix. The Patches page reads the mean time to patch
    from here, and shows a figure only from five pairs of a kind in its window (30 days, or 90).

    A pair is never filed for a stamp the host still holds: the sweep files one when the host reports none left. The one pair that is a stamp of build_patch_age is tnas's
    security update (see _DEMO_PATCH_SEC_CLEARED), first seen when that stamp said and cleared 3 days ago, while its three other updates are still waiting."""
    t = now()
    out = {}
    for host, episodes in _DEMO_PATCH_EPISODES.items():
        rng = _seeded_random('patch-done', host)
        pairs = []
        for days, all_hours, sec_hours in episodes:
            # the checks run about hourly, so the stamps are not on the dot: a drawn spread of a few hours for the day, and a drawn part of an hour for the wait
            cleared = t - 86400 * days - rng.randint(0, 20000)
            first = cleared - 3600 * all_hours - rng.randint(0, 1800)
            pairs.append([first, cleared, 'all'])
            if sec_hours is not None:
                pairs.append([first, first + 3600 * sec_hours if sec_hours < all_hours else cleared, 'sec'])
        out[host] = pairs
    host, seen_days, cleared_days = _DEMO_PATCH_SEC_CLEARED
    out.setdefault(host, []).append([t - 86400 * seen_days, t - 86400 * cleared_days, 'sec'])
    # oldest first, and where one check cleared both kinds the pair for any update before the one for the security updates
    return {host: {'done': sorted(pairs, key=lambda p: (p[1], p[2] != 'all'))} for host, pairs in sorted(out.items())}


def build_image_cves() -> dict:
    """Container image CVE findings → image_cves.json. Shape verified
    against _ingest_image_cves/_sanitize_image_cves (api.py ~26036-26093):
    {device_id: {ts, images: [{image, critical, high, medium, top:
    [{id, pkg, severity, installed, fixed}]}]}}."""
    return {
        'gt01': {'ts': now() - 3600 * 6, 'images': [
            {'image': 'gitea/gitea:1.22', 'critical': 0, 'high': 1, 'medium': 3,
             'top': [{'id': 'CVE-2024-23456', 'pkg': 'libssl3', 'severity': 'high',
                      'installed': '3.0.11', 'fixed': '3.0.13'}]},
        ]},
        'nc01': {'ts': now() - 3600 * 5, 'images': [
            {'image': 'nextcloud:30-apache', 'critical': 1, 'high': 2, 'medium': 4,
             'top': [{'id': 'CVE-2023-99999', 'pkg': 'libxml2', 'severity': 'critical',
                      'installed': '2.9.14', 'fixed': '2.11.7'}]},
        ]},
        'ha01': {'ts': now() - 3600 * 8, 'images': [
            {'image': 'redis:7', 'critical': 0, 'high': 0, 'medium': 1, 'top': []},
        ]},
    }


def build_cve_campaigns() -> dict:
    """CVE remediation campaigns → cve_campaigns.json. Shape verified
    against handle_cve_campaigns/handle_cve_campaign (api.py ~48781-48886):
    {"campaigns": [{id,name,owner,cve_ids,severities,kev_only,target_date,
    created_at,completed_at,samples:[{ts,affected}]}], "_last_sample"}."""
    created = now() - 86400 * 21
    return {
        'campaigns': [
            {'id': 'camp_' + _stable_hex('campaign', 'kev-burndown', nbytes=5),
             'name': 'Critical KEV burn-down Q3', 'owner': 'alice',
             'cve_ids': [], 'severities': ['critical'], 'kev_only': True,
             'target_date': _iso_in_days(21), 'created_at': created,
             'completed_at': None,
             'samples': [{'ts': created + 86400 * i, 'affected': max(0, 6 - i)}
                         for i in range(0, 21, 3)]},
        ],
        '_last_sample': now() - 3600 * 12,
    }


def build_lldp_neighbors() -> dict:
    """LLDP topology discovery → lldp_neighbors.json. Shape verified
    against the heartbeat ingest (api.py ~16380-16395): {device_id: {ts,
    neighbors: [{local_if, peer_name, peer_port, mgmt_ip}]}}. Mirrors the
    real connected_to topology so it reads as confirmation, not noise."""
    ts = now() - 900
    return {
        'pmx01': {'ts': ts, 'neighbors': [
            {'local_if': 'eno1', 'peer_name': 'switch-rack',
             'peer_port': 'GigabitEthernet1/0/3', 'mgmt_ip': '10.0.0.2'}]},
        'tnas': {'ts': ts, 'neighbors': [
            {'local_if': 'mgmt0', 'peer_name': 'switch-rack',
             'peer_port': 'GigabitEthernet1/0/4', 'mgmt_ip': '10.0.0.2'}]},
        'fw01': {'ts': ts, 'neighbors': [
            {'local_if': 'em1', 'peer_name': 'switch-core',
             'peer_port': 'GigabitEthernet1/0/1', 'mgmt_ip': '10.0.0.1'}]},
    }


def build_sudo_log() -> dict:
    """Sudo audit trail → sudo_log.json. Shape verified against the
    heartbeat ingest + _redact_sudo_command (api.py ~16322-16348, ~28644):
    {device_id: [{ts, user, tty, pwd, target, command}]}."""
    entries = [
        ('pmx01', 'alice', 'pts/0', '/root', 'root', 'apt-get update && apt-get -y upgrade'),
        ('pmx01', 'alice', 'pts/0', '/root', 'root', 'systemctl restart pveproxy'),
        ('tnas',  'bob',   'pts/1', '/home/bob', 'root', 'zpool status tank'),
        ('fw01',  'alice', '',      '/root', 'root', 'visudo -c'),
        ('gt01',  'bob',   'pts/0', '/opt/gitea', 'root', 'useradd -m deploy'),
    ]
    out = {}
    for i, (dev_id, user, tty, pwd, target, command) in enumerate(entries):
        out.setdefault(dev_id, []).append({
            'ts': now() - 3600 * (48 - i * 6), 'user': user, 'tty': tty,
            'pwd': pwd, 'target': target, 'command': command,
        })
    return out


def build_incidents() -> dict:
    """Status-page incidents → incidents.json. Shape verified against
    handle_incidents/handle_incident_update (api.py ~36894-36934):
    {"incidents": [{id,title,impact,status,created_at,updated_at,
    updates:[{ts,status,body}]}]}. impact in (minor,major,maintenance),
    status in (investigating,identified,monitoring,resolved)."""
    t0 = now() - 86400 * 18
    return {'incidents': [
        {'id': 'inc_' + _stable_hex('incident', 1, nbytes=5),
         'title': 'Elevated latency — Frankfurt DC',
         'impact': 'minor', 'status': 'resolved',
         'created_at': t0, 'updated_at': t0 + 3600 * 3,
         'updates': [
             {'ts': t0, 'status': 'investigating',
              'body': 'Investigating elevated response times on Frankfurt-hosted services.'},
             {'ts': t0 + 3600, 'status': 'identified',
              'body': 'Identified as a saturated uplink on the DC rack switch.'},
             {'ts': t0 + 3600 * 3, 'status': 'resolved',
              'body': 'Uplink capacity restored; latency back to baseline.'},
         ]},
        {'id': 'inc_' + _stable_hex('incident', 2, nbytes=5),
         'title': 'Scheduled maintenance — Nextcloud upgrade',
         'impact': 'maintenance', 'status': 'resolved',
         'created_at': t0 + 86400 * 10, 'updated_at': t0 + 86400 * 10 + 3600,
         'updates': [
             {'ts': t0 + 86400 * 10, 'status': 'monitoring',
              'body': 'Nextcloud upgraded to 30.x; monitoring for regressions.'},
             {'ts': t0 + 86400 * 10 + 3600, 'status': 'resolved',
              'body': 'No issues observed; maintenance window closed.'},
         ]},
    ]}


def build_commands() -> dict:
    """Pending command queue → commands.json. Shape verified against
    handle_command_queue/_queue_command (api.py ~17458/17310): a FLAT dict
    of device_id -> [raw command strings] — NOT a list of objects. Dispatch
    history lives separately in history.json (see build_history)."""
    return {'ng01': ['exec:systemctl restart nginx'], 'pmx01': ['reboot']}


def build_update_logs() -> dict:
    """Rolling apt/dnf update-run history → update_logs.json. Shape
    verified against the heartbeat ingest (api.py ~15955-15972): {device_id:
    [{started_at,finished_at,exit_code,output,package_manager,triggered_by}]}."""
    def _run(dev_id, offset_days, ok, pm, extra=''):
        started = now() - 86400 * offset_days
        return {'started_at': started, 'finished_at': started + 38,
                'exit_code': 0 if ok else 1,
                'output': (f'Reading package lists...\nBuilding dependency tree...\n'
                           f'{extra or "0 upgraded, 3 newly installed, 0 to remove."}'),
                'package_manager': pm, 'triggered_by': ''}
    return {
        'ng01':  [_run('ng01', 14, True, 'apt'), _run('ng01', 3, True, 'apt')],
        'gt01':  [_run('gt01', 20, True, 'apt'),
                  _run('gt01', 6, False, 'apt', 'E: Unable to fetch some archives.')],
        'pi1':   [_run('pi1', 9, True, 'apt')],
    }


# ─── v6.2.3 coverage fill: previously-unseeded stores ────────────────────────

def build_webhook_log() -> dict:
    """Outbound webhook delivery log → webhook_log.json. Shape verified
    against _log_webhook (api.py ~6959: {entries: [{ts, event, url, status,
    detail}]}) and handle_webhook_log (webhook_log_handlers.py — reverses the
    list, so oldest-first on disk). Status strings mirror the real writer:
    an int HTTP status stringified on success ('204'), 'error' on transport
    failure, 'suppressed'/'disabled' for filtered sends."""
    discord = 'https://discord.com/api/webhooks/000000000000000000/demo-not-a-real-webhook'
    pushover = 'https://api.pushover.net/1/messages.json'
    name_of = {d['id']: d['name'] for d in FAKE_DEVICES}
    # (event, dev_id-or-None, url, status, detail, age_minutes)
    specs = [
        ('device_offline',      'jf01',  discord,  '204', 'OK (204) [discord]',  4020),
        ('device_offline',      'jf01',  pushover, '200', 'OK (200) [pushover]', 4020),
        ('smart_failure',       'tnas',  discord,  '204', 'OK (204) [discord]',  3610),
        ('metric_critical',     'nc01',  discord,  '204', 'OK (204) [discord]',  2900),
        ('metric_critical',     'nc01',  pushover, '200', 'OK (200) [pushover]', 2899),
        ('cve_found',           'nc01',  discord,  '204', 'OK (204) [discord]',  2410),
        ('brute_force_detected','fw01',  discord,  '204', 'OK (204) [discord]',  1980),
        # A transient Discord outage: two failures (these also seeded the DLQ),
        # then service recovers.
        ('service_down',        'jf01',  discord,  'error',
         'URLError [discord]: timed out', 1445),
        ('backup_stale',        'gt01',  discord,  '429',
         'HTTP 429 [discord]: Too Many Requests', 1430),
        ('service_up',          'jf01',  discord,  '204', 'OK (204) [discord]',  1390),
        ('drift_detected',      'fw01',  discord,  '204', 'OK (204) [discord]',  1120),
        ('patch_alert',         'pmx01', discord,  '204', 'OK (204) [discord]',   840),
        # Quiet-hours suppression (config seeds quiet_hours 22:00–07:00).
        ('metric_warning',      'pmx01', discord,  'suppressed',
         'quiet hours (min severity high)', 610),
        ('kernel_outdated',     'pmx01', discord,  '204', 'OK (204) [discord]',   300),
        ('tls_expiry',          None,    discord,  '204', 'OK (204) [discord]',    95),
        ('device_online',       'pi1',   discord,  '204', 'OK (204) [discord]',    40),
    ]
    entries = []
    for event, dev_id, url, status, detail, age_min in specs:
        d = f'{name_of.get(dev_id, "")}: {detail}' if dev_id else detail
        entries.append({'ts': now() - age_min * 60, 'event': event,
                        'url': url, 'status': status, 'detail': d[:512]})
    return {'entries': entries}


def build_webhook_dlq() -> dict:
    """Webhook dead-letter queue → webhook_dlq.json. Shape verified against
    _dlq_record (api.py ~6996): {entries: [{id, ts, event, url, dest, payload,
    message, title, priority, error, attempts}]}. The two entries match the
    two failed deliveries in build_webhook_log. `dest` mirrors the discord
    destination seeded in build_config's webhook_urls (the DLQ list view pops
    it and reduces url to host, so nothing secret leaks on read)."""
    discord_dest = {
        'id': 'wh_discord_demo', 'name': 'Discord — operations channel',
        'url': 'https://discord.com/api/webhooks/000000000000000000/demo-not-a-real-webhook',
        'format': 'discord', 'enabled': True,
    }
    return {'entries': [
        {'id': 'dlq_' + _stable_hex('dlq', 1, nbytes=8),
         'ts': now() - 1445 * 60, 'event': 'service_down',
         'url': discord_dest['url'], 'dest': discord_dest,
         'payload': {'device_id': 'jf01', 'device_name': 'jellyfin.lab',
                     'unit': 'jellyfin.service'},
         'message': 'jellyfin.service is down on jellyfin.lab',
         'title': 'RemotePower: service down', 'priority': 4,
         'error': 'URLError: timed out', 'attempts': 2},
        {'id': 'dlq_' + _stable_hex('dlq', 2, nbytes=8),
         'ts': now() - 1430 * 60, 'event': 'backup_stale',
         'url': discord_dest['url'], 'dest': discord_dest,
         'payload': {'device_id': 'gt01', 'device_name': 'gitea.lab',
                     'label': 'gitea-dump', 'age_hours': 52},
         'message': 'Backup older than threshold on gitea.lab (gitea-dump, 52h)',
         'title': 'RemotePower: backup stale', 'priority': 3,
         'error': 'HTTP 429: Too Many Requests', 'attempts': 1},
    ]}


def build_notify_health() -> dict:
    """The destination that keeps failing → notify_health.json (8.0.1 store, shown from 8.0.2): {'wh:<destination id>': {fails, since, last, error, label, alerted}}, the row
    `_note_delivery` keeps for a destination, so that Settings > Notifications marks its card as failing.

    Apprise is the one: its address is a name that does not resolve (apprise.lab), so each delivery to it ends in a failed name lookup, which the row keeps as `name or service not known`. Four deliveries in a row have failed since a little over three hours ago, the last one nine minutes ago;
    `alerted` is true because the third failure raised the alert, once. The text is the one the delivery wrote with any address in it replaced, and the row holds no address and
    no destination setting. The two other destinations have no row: they are not failing, and the delivery log of build_webhook_log shows their deliveries get through."""
    t = now()
    dest = next(d for d in build_config()['webhook_urls'] if d['id'] == 'wh_apprise_demo')
    return {('wh:' + dest['id'])[:64]: {
        'fails':   4,
        'since':   t - 3 * 3600 - 25 * 60,
        'last':    t - 9 * 60,
        'error':   'name or service not known',
        'label':   dest['name'][:80],
        'alerted': True,
    }}


def build_ipam_state() -> dict:
    """IP-conflict sweep state → ipam_state.json. Shape verified against
    run_ipam_conflicts_if_due (rack_ipam_handlers.py ~433): {last_run,
    conflicts: [ip], mac_conflicts: [mac]} — dedup state for the edge-triggered
    ip_conflict/mac_conflict events, NOT the occupancy model (occupancy is
    derived live from device/CMDB IPs vs the seeded subnets.json). The seeded
    fleet has no duplicate IPs/MACs, so both lists are honestly empty; a fresh
    last_run keeps the first real sweep from instantly rewriting the file."""
    return {'last_run': now() - 120, 'conflicts': [], 'mac_conflicts': []}


def build_snmp_traps() -> dict:
    """Inbound SNMP traps → snmp_traps.json. Shape verified against
    handle_snmp_trap_in (api.py ~51808: {device_id: [{ts, oid, value, type,
    agent}]}) and the per-device drawer read (snmp_device_handlers.py ~73,
    tail-50 newest-first). Seeded only for the agentless SNMP devices that
    build_snmp_data covers; sw02's link flap lines up with the
    snmp_unreachable/snmp_recover pair in build_fleet_events."""
    ip_of = {d['id']: d['ip'] for d in FAKE_DEVICES}
    # (dev_id, age_minutes, oid, value, type)
    specs = [
        # sw02: a port flap earlier today (linkDown → linkUp), then a config save.
        ('sw02', 310, '1.3.6.1.6.3.1.1.5.3', 'ifIndex 14 (ge-0/0/14) down', 'linkDown'),
        ('sw02', 305, '1.3.6.1.6.3.1.1.5.4', 'ifIndex 14 (ge-0/0/14) up',   'linkUp'),
        ('sw02',  85, '1.3.6.1.4.1.41112.1.6.3.1', 'configuration committed', 'enterprise'),
        # sw01: an authentication-failure trap from a mistyped community.
        ('sw01', 950, '1.3.6.1.6.3.1.1.5.5', 'wrong community from 10.0.2.80',
         'authenticationFailure'),
        # ap01 rebooted overnight (coldStart on power restore).
        ('ap01', 620, '1.3.6.1.6.3.1.1.5.1', 'agent restarted', 'coldStart'),
    ]
    out = {}
    for dev_id, age_min, oid, value, typ in specs:
        out.setdefault(dev_id, []).append({
            'ts': now() - age_min * 60, 'oid': oid, 'value': value,
            'type': typ, 'agent': ip_of.get(dev_id, ''),
        })
    for traps in out.values():
        traps.sort(key=lambda t: t['ts'])
    return out


def build_quotes() -> dict:
    """Sales quotes → quotes.json. Shape verified against handle_quotes /
    _quote_row / billing.quote_effective_status (api.py ~13279): {quotes: [...],
    quote_seq}. Line items are the sanitized {kind:'other', label, qty, unit,
    amount} rows _quote_line_items builds; totals follow billing.invoice_totals
    (VAT on the subtotal). Site ids + VAT rates match build_billing; the sent
    quote with a lapsed valid_until renders as 'expired' at read time."""
    def _q(seq, site, status, vat, items, created_days, valid_days, notes=''):
        line_items = [{'kind': 'other', 'label': lbl, 'qty': qty, 'unit': unit,
                       'amount': round(qty * unit, 2)} for lbl, qty, unit in items]
        subtotal = round(sum(li['amount'] for li in line_items), 2)
        vat_amount = round(subtotal * vat / 100, 2)
        return {
            'id': 'qte_' + _stable_hex('quote', seq),
            'number': f'Q-{seq:05d}', 'site_id': site, 'status': status,
            'currency': 'EUR', 'vat_rate': vat, 'line_items': line_items,
            'subtotal': subtotal, 'vat_amount': vat_amount,
            'total': round(subtotal + vat_amount, 2),
            'created_at': now() - 86400 * created_days, 'created_by': 'alice',
            'valid_until': now() + 86400 * valid_days,
            'notes': notes, 'invoice_id': '',
        }
    quotes = [
        # Stored 'sent' but valid_until has lapsed → reads as 'expired'.
        _q(1, SITE_HQ, 'sent', 25.0,
           [('Wi-Fi refresh — 4× U6-Pro AP', 4.0, 189.0),
            ('Installation & survey (Standard rate)', 6.0, 110.0)],
           created_days=45, valid_days=-10,
           notes='Superseded by Q-00003 after scope change.'),
        # Accepted — awaiting conversion to an invoice.
        _q(2, SITE_DC, 'accepted', 19.0,
           [('Backup target expansion — 2× 8 TB IronWolf', 2.0, 245.0),
            ('Install + pool rebuild (Project rate)', 4.0, 130.0)],
           created_days=12, valid_days=18),
        # Freshly sent, still open.
        _q(3, SITE_HQ, 'sent', 25.0,
           [('Wi-Fi refresh — 3× U6-Pro AP (revised scope)', 3.0, 189.0),
            ('Installation & survey (Standard rate)', 4.0, 110.0),
            ('PoE budget upgrade — switch-core PSU', 1.0, 320.0)],
           created_days=4, valid_days=26),
    ]
    return {'quotes': quotes, 'quote_seq': len(quotes)}


def build_pii_findings() -> dict:
    """Regulated-data inventory → pii_findings.json. Shape verified against
    _ingest_pii_findings / handle_pii_list (api.py ~31014/31018): {device_id:
    {findings: [{path, kind, count, lines}], ts}}. Kinds must be in _PII_KINDS
    (email, credit_card, ssn, iban, phone). Counts only — the scanner never
    ships values, so neither does the seed."""
    return {
        'nc01': {'ts': now() - 3600 * 9, 'findings': [
            {'path': '/srv/nextcloud/data/mette/files/customers.csv',
             'kind': 'email', 'count': 412, 'lines': [2, 3, 4, 5, 6]},
            {'path': '/srv/nextcloud/data/mette/files/customers.csv',
             'kind': 'phone', 'count': 388, 'lines': [2, 3, 4, 5, 6]},
            {'path': '/srv/nextcloud/data/finance/sepa-batch-2026-06.xml',
             'kind': 'iban', 'count': 37, 'lines': [14, 52, 90]},
        ]},
        'gt01': {'ts': now() - 3600 * 11, 'findings': [
            {'path': '/home/git/repos/ops-scripts.git/hooks/notify.sh',
             'kind': 'email', 'count': 3, 'lines': [12, 13, 14]},
        ]},
        'tnas': {'ts': now() - 3600 * 7, 'findings': [
            {'path': '/tank/archive/2019-webshop-export/orders.sql',
             'kind': 'credit_card', 'count': 6, 'lines': [1044, 2210]},
            {'path': '/tank/archive/2019-webshop-export/orders.sql',
             'kind': 'email', 'count': 1520, 'lines': [8, 9, 10]},
        ]},
    }


def build_disk_usage() -> dict:
    """Per-host du top-consumers → disk_usage.json. Shape verified against
    _ingest_disk_usage / handle_disk_usage (api.py ~31151/30879): {device_id:
    {paths: {mount: [{path, bytes}]}, ts}} (read back via _entity_read_one,
    which is load()[dev_id] on the JSON backend). Mounts/fill levels line up
    with the hosts the metrics builders show under disk pressure."""
    G = 1024 ** 3
    return {
        'nc01': {'ts': now() - 3600 * 6, 'paths': {
            '/': [
                {'path': '/srv/nextcloud/data',        'bytes': int(212 * G)},
                {'path': '/var/lib/mysql',             'bytes': int(18 * G)},
                {'path': '/var/log',                   'bytes': int(6 * G)},
                {'path': '/var/lib/docker/overlay2',   'bytes': int(5 * G)},
            ],
        }},
        'pmx01': {'ts': now() - 3600 * 8, 'paths': {
            '/': [
                {'path': '/var/lib/vz/images',         'bytes': int(310 * G)},
                {'path': '/var/lib/vz/dump',           'bytes': int(88 * G)},
                {'path': '/var/log',                   'bytes': int(3 * G)},
            ],
        }},
        'jf01': {'ts': now() - 3600 * 5, 'paths': {
            '/': [
                {'path': '/media/library/movies',      'bytes': int(640 * G)},
                {'path': '/media/library/tv',          'bytes': int(410 * G)},
                {'path': '/var/lib/jellyfin/transcodes', 'bytes': int(22 * G)},
            ],
        }},
    }


def build_wan_state() -> dict:
    """Public-IP watch → wan_state.json. Shape verified against
    run_wan_ip_check_if_due / handle_wan_status (api.py ~33586/33889): {ip,
    checked, online, outages: [{start, end}], first_seen, since}. Two short
    resolved outages in the 30-day window give the uptime% and outage log
    something to show; no open outage (online: True)."""
    return {
        'ip': '203.0.113.42',                    # TEST-NET-3 — never routable
        'checked': now() - 90,
        'online': True,
        'outages': [
            {'start': now() - 86400 * 19 - 3600, 'end': now() - 86400 * 19 - 3600 + 840},
            {'start': now() - 86400 * 3 - 7200,  'end': now() - 86400 * 3 - 7200 + 260},
        ],
        'first_seen': now() - 86400 * 45,
        'since': now() - 86400 * 3 - 7200 + 260,   # online since the last outage ended
    }


def build_portal_ticket_queue() -> dict:
    """Customer-portal submissions awaiting operator approval →
    portal_ticket_queue.json. Shape verified against handle_portal_tickets /
    handle_portal_ticket_queue (api.py ~8639/8656): {pending: [{id, subject,
    message, site, contact_id, contact_name, contact_email, created_at}]}.
    Contact/site ids reuse build_contacts' portal-enabled HQ contact.
    (portal_state.json — magic-link nonces + live sessions — is NOT seeded: it's auth state, nothing renders it.)"""
    return {'pending': [
        {'id': 'ptq_' + _stable_hex('ptq', 1, nbytes=5),
         'subject': 'Guest Wi-Fi drops in the canteen',
         'message': 'Since Monday the guest network drops every ~20 minutes in '
                    'the canteen area. The office floor is fine. Can someone '
                    'check the access point coverage?',
         'site': SITE_HQ,
         'contact_id': _stable_id('contact', 1),
         'contact_name': 'Mette Sørensen',
         'contact_email': 'mette@acme-hosting.example',
         'created_at': now() - 3600 * 5},
        {'id': 'ptq_' + _stable_hex('ptq', 2, nbytes=5),
         'subject': 'Request: extra storage for the design team',
         'message': 'The design share is at 90%. Could we get another 500 GB '
                    'allocated before the end of the month?',
         'site': SITE_HQ,
         'contact_id': _stable_id('contact', 1),
         'contact_name': 'Mette Sørensen',
         'contact_email': 'mette@acme-hosting.example',
         'created_at': now() - 3600 * 26},
    ]}


# ── v6.4.1 coverage fill ────────────────────────────────────────────────────
# The v6.4.x headline surfaces landed unseeded, so the demo showed them as
# empty "not configured" pages. Every shape below was read out of the handler
# that consumes it (cited per builder) rather than guessed.

def build_kmip() -> dict:
    """KMIP key server config + PKI + registered appliance clients → kmip.json.
    Shape verified against handle_kmip_status / handle_kmip_clients
    (kmip_handlers.py:455/620): {enabled, daemon:{bind,last_state_fetch},
    ca:{...}, server_cert:{...}, clients:{cid:{name,kind,fingerprint,created,
    created_by,revoked,not_after,address,last_seen,last_peer}}}.
    No private key material is seeded — the demo shows the inventory, never a
    key. Fingerprints are stable fakes, not real certificate digests."""
    t = now()
    return {
        'enabled': True,
        'rev': 7,
        'daemon': {'bind': '0.0.0.0:5696', 'last_state_fetch': t - 45,
                   'version': '6.4.1'},
        'ca': {'subject': 'RemotePower KMIP CA', 'created': t - 86400 * 21,
               'not_after': t + 86400 * 3630},
        'server_cert': {'hosts': ['kmip.acme-hosting.example', '10.20.0.10'],
                        'created': t - 86400 * 21, 'not_after': t + 86400 * 720},
        'clients': {
            _stable_id('kmip', 'nas'): {
                'name': 'tnas — encrypted datasets', 'kind': 'truenas',
                'fingerprint': _stable_hex('kmipfp', 'nas', nbytes=20),
                'created': t - 86400 * 20, 'created_by': 'admin',
                'revoked': False, 'not_after': t + 86400 * 700,
                'address': '10.20.0.31', 'last_seen': t - 300,
                'last_peer': '10.20.0.31'},
            _stable_id('kmip', 'dsm'): {
                'name': 'syn01 — shared folder keys', 'kind': 'synology',
                'fingerprint': _stable_hex('kmipfp', 'dsm', nbytes=20),
                'created': t - 86400 * 14, 'created_by': 'admin',
                'revoked': False, 'not_after': t + 86400 * 706,
                'address': '10.20.0.32', 'last_seen': t - 1800,
                'last_peer': '10.20.0.32'},
            _stable_id('kmip', 'esx'): {
                'name': 'esx01 — VM encryption (retired host)',
                'kind': 'vsphere',
                'fingerprint': _stable_hex('kmipfp', 'esx', nbytes=20),
                'created': t - 86400 * 40, 'created_by': 'admin',
                'revoked': True, 'revoked_at': t - 86400 * 3,
                'not_after': t + 86400 * 680, 'address': '10.20.0.20'},
        },
    }


def build_kmip_objects() -> dict:
    """Managed key inventory → kmip_objects.json. Shape verified against
    handle_kmip_keys (kmip_handlers.py:913): {objects: {uid: {name, kind,
    state, client_id, created, algo, length}}}. `material` is
    ABSENT — real records hold it AES-256-GCM-encrypted and the demo has no
    business carrying key bytes at all."""
    t = now()
    nas, dsm = _stable_id('kmip', 'nas'), _stable_id('kmip', 'dsm')
    return {'objects': {
        _stable_hex('kmipobj', 1, nbytes=8): {
            'name': 'tank/secure', 'kind': 'symmetric', 'state': 'active',
            'client_id': nas, 'created': t - 86400 * 20,
            'algo': 'AES', 'length': 256},
        _stable_hex('kmipobj', 2, nbytes=8): {
            'name': 'tank/backups', 'kind': 'symmetric', 'state': 'active',
            'client_id': nas, 'created': t - 86400 * 18,
            'algo': 'AES', 'length': 256},
        _stable_hex('kmipobj', 3, nbytes=8): {
            'name': 'volume1 (DSM)', 'kind': 'symmetric', 'state': 'active',
            'client_id': dsm, 'created': t - 86400 * 14,
            'algo': 'AES', 'length': 256},
        _stable_hex('kmipobj', 4, nbytes=8): {
            'name': 'vmfs-esx01-old', 'kind': 'symmetric',
            'state': 'deactivated', 'client_id': _stable_id('kmip', 'esx'),
            'created': t - 86400 * 40, 'algo': 'AES', 'length': 256},
    }}


def build_kmip_log() -> dict:
    """KMIP activity log → kmip_log.json. Shape verified against _kmip_log
    (kmip_handlers.py:365): {entries: [{ts, kind, ...fields}]}. Kinds seen in
    the code: 'admin' (op/actor/client), 'op' (KMIP operation), 'conn'."""
    t = now()
    nas, dsm = _stable_id('kmip', 'nas'), _stable_id('kmip', 'dsm')
    return {'entries': [
        {'ts': t - 86400 * 21, 'kind': 'admin', 'op': 'enable',
         'actor': 'admin', 'ok': True},
        {'ts': t - 86400 * 20, 'kind': 'admin', 'op': 'client_create',
         'actor': 'admin', 'client_id': nas,
         'client': 'tnas — encrypted datasets', 'ok': True},
        {'ts': t - 86400 * 20, 'kind': 'op', 'op': 'Create',
         'client_id': nas, 'client': 'tnas — encrypted datasets', 'ok': True},
        {'ts': t - 86400 * 14, 'kind': 'admin', 'op': 'client_create',
         'actor': 'admin', 'client_id': dsm,
         'client': 'syn01 — shared folder keys', 'ok': True},
        {'ts': t - 86400 * 3, 'kind': 'admin', 'op': 'client_revoke',
         'actor': 'admin', 'client_id': _stable_id('kmip', 'esx'),
         'client': 'esx01 — VM encryption (retired host)', 'ok': True},
        {'ts': t - 3600 * 6, 'kind': 'conn', 'peer': '10.20.0.31',
         'client_id': nas, 'ok': False,
         'detail': 'TLS handshake failed: client certificate expired'},
        {'ts': t - 1800, 'kind': 'op', 'op': 'Get', 'client_id': dsm,
         'client': 'syn01 — shared folder keys', 'ok': True},
        {'ts': t - 300, 'kind': 'op', 'op': 'Get', 'client_id': nas,
         'client': 'tnas — encrypted datasets', 'ok': True},
    ]}


def build_flow() -> dict:
    """Agentless NetFlow/IPFIX rollup per exporter → flow.json. Shape verified
    against _ingest_flow (flow_handlers.py:66): {dev_id: {latest: {ts,
    total_bytes, total_packets, flows, talkers:[{ip,bytes,pkts}],
    conversations:[{src,dst,dport,proto,bytes,pkts}], protos:{}}}}.

    v7.0.2: the exporter was keyed 'rtr01' and the addresses were 10.20.0.x —
    neither a device nor an IP this fleet has. `_dep_ip_index` maps a
    conversation endpoint to a device by its `ip`/`hostname`, so not one
    conversation resolved to a pair and the dependency-verification card had
    nothing to verify however many edges were declared. The exporter is now the
    firewall (which is what exports flow in this topology) and every endpoint is
    a seeded device address, matched to the depends_on edges build_devices
    declares.
    """
    t = now()
    return {'fw01': {'latest': {
        'ts': t - 120,
        'total_bytes': 41_884_233_100, 'total_packets': 38_221_904,
        'flows': 18_442,
        'talkers': [
            {'ip': '10.0.2.20', 'bytes': 12_884_233_100, 'pkts': 9_221_904},   # ng01
            {'ip': '10.0.2.60', 'bytes': 9_112_004_882, 'pkts': 7_004_113},    # nc01
            {'ip': '10.0.1.20', 'bytes': 6_774_991_003, 'pkts': 5_882_441},    # tnas
            {'ip': '10.0.2.30', 'bytes': 3_004_112_887, 'pkts': 2_774_003},    # jf01
        ],
        'conversations': [
            # ng01 → nc01 (the reverse proxy in front of Nextcloud)
            {'src': '10.0.2.20', 'dst': '10.0.2.60', 'dport': 443,
             'proto': 6, 'bytes': 4_882_113_004, 'pkts': 3_774_112},
            # nc01 → tnas (the CIFS share its data lives on)
            {'src': '10.0.2.60', 'dst': '10.0.1.20', 'dport': 445,
             'proto': 6, 'bytes': 3_112_884_002, 'pkts': 2_884_003},
            # jf01 → tnas (the media library, over NFS)
            {'src': '10.0.2.30', 'dst': '10.0.1.20', 'dport': 2049,
             'proto': 6, 'bytes': 1_774_003_118, 'pkts': 1_442_887},
            # gt01 → pmx01 is DECLARED but absent here on purpose, so the
            # dependency card has one edge in each state.
            {'src': '10.0.2.80', 'dst': '10.0.2.20', 'dport': 9100,
             'proto': 6, 'bytes': 884_112_003, 'pkts': 774_112},
        ],
        'protos': {'tcp': 36_112_884, 'udp': 2_004_882, 'icmp': 104_138},
    },
        # v6.4.3: the rolling history _ingest_flow maintains — {ts, total_bytes,
        # flows} only. It was absent here, so the drawer's trend sparkline had
        # nothing to draw on a demo install and no history consumer was ever
        # exercised. 24 entries is what the server keeps (~4 minutes at a 10s
        # flush — see _FLOW_HISTORY, whose comment used to claim 4 hours).
        'history': [{'ts': t - 10 * m,
                     'total_bytes': 4_200_000 - m * 90_000,
                     'flows': 900 - m * 12} for m in range(24, 0, -1)]}}


# v7.0.2: declared service dependencies. `depends_on` on the DEVICE record is
# what /api/dependency-health and run_flow_dep_check_if_due enumerate — with
# none declared the network map reported 0 dependency edges and the health
# endpoint 0 rows, whatever flow.json held. Each edge below is confirmed by a
# conversation in build_flow(), except gt01 -> pmx01, which is left unobserved
# so the card shows a link in each state.
_DEMO_DEPENDS_ON = {
    'ng01': ['nc01'],
    'nc01': ['tnas'],
    'jf01': ['tnas'],
    'gt01': ['pmx01'],
}


def build_report_archive() -> dict:
    """Delivered reports kept for audit → report_archive.json.

    v7.0.2: nothing seeded this, so Reports → Archive said "No reports delivered
    yet" — on the one page whose whole point is that a past-dated posture report
    is otherwise unreconstructable. Entry shape is _archive_report's
    (reports_handlers.py): {id, ts, kind, name, site, site_name, sections,
    health, report}, and the body carries the section keys
    reports_handlers._REPORT_SECTIONS names, because the archive viewer renders
    the stored body rather than recomputing anything.
    """
    def _body(ts, total, online, score, grade, pending, crit):
        return {
            'generated_ts':   ts,
            'server_version': CURRENT_VERSION,
            'server_name':    'RemotePower Demo',
            'brand':          {'name': '', 'accent': ''},
            'sections':       ['attention', 'cve', 'devices', 'health',
                               'patches', 'posture', 'sla'],
            'devices':        {'total': total, 'online': online,
                               'offline': total - online},
            'sla':            {'days': 30, 'fleet_uptime_pct': 99.62},
            'patches':        {'devices_with_patches': 8,
                               'total_pending': pending, 'sla_violations': 1},
            'cve':            {'critical': crit, 'high': 6, 'medium': 14,
                               'devices_scanned': 14},
            'health':         {'score': score, 'grade': grade, 'worst': []},
            'attention':      {'critical': 2, 'warning': 5},
            'posture':        {'firewall_off': ['jellyfin.lab'],
                               'firewall_off_count': 1,
                               'ssh_weak': [], 'ssh_weak_count': 0,
                               'autoupdate_off': ['backup.lab'],
                               'autoupdate_off_count': 1,
                               'encryption_off': ['backup.lab'],
                               'encryption_off_count': 1},
        }

    rows = [
        ('monthly', 'Monthly posture — board pack', 60, 88, 'B', 41, 3),
        ('monthly', 'Monthly posture — board pack', 30, 91, 'A', 33, 2),
        ('scheduled', 'Weekly — London edge site', 7, 94, 'A', 12, 1),
    ]
    entries = []
    for kind, name, days_ago, score, grade, pending, crit in rows:
        ts = now() - 86400 * days_ago
        body = _body(ts, 18, 18, score, grade, pending, crit)
        entries.append({
            'id':        'rpt-' + _stable_hex('report', name, days_ago),
            'ts':        ts,
            'kind':      kind,
            'name':      name,
            'site':      SITE_EDGE if 'London' in name else '',
            'site_name': 'Edge — London' if 'London' in name else '',
            'sections':  body['sections'],
            'health':    score,
            'report':    body,
        })
    return {'entries': entries, 'trimmed': 0}


def build_flow_deps() -> dict:
    """Per-edge observed state for the flow-derived dependency map.

    Shape from run_flow_dep_check_if_due (flow_handlers.py): {'edges':
    {'<device>:<upstream>': {last_observed, ever_observed, alerted}},
    'last_run': ts}. The sweep PRUNES any key not currently declared, so these
    must be exactly the _DEMO_DEPENDS_ON edges.
    """
    t = now()
    edges = {}
    for did, ups in _DEMO_DEPENDS_ON.items():
        for up in ups:
            observed = did != 'gt01'      # the one edge nothing has confirmed
            edges[f'{did}:{up}'] = {
                'last_observed': t - 150 if observed else 0,
                'ever_observed': observed,
                'alerted': False,
            }
    return {'edges': edges, 'last_run': t}


def build_incident_memory() -> dict:
    """Cross-fleet incident outcome memory → incident_memory.json. Feeds the
    triage `prior_incidents` evidence tool, the `incident_memory` RAG source and
    the Alerts page's "What happened last time" card: resolved alerts harvested
    into durable, tenant-tagged records so a repeat alert can cite what fixed it
    last time.

    v6.4.2: this builder wrote a shape NOTHING reads. The store's key is
    `outcomes` (not `incidents`) and every consumer reads `root_cause` /
    `resolved_at` / `rating` — so on a demo install the handler returned
    `{"outcomes": [], "count": 0}`, the RAG source contributed zero docs, and the
    evidence tool had no priors. Two further mismatches were silent for the same
    reason: `disk_full`/`cert_expiring` are not real EVENT_REGISTRY events (so
    same-event ranking could never fire), and `tenant: None` never equals
    `_device_tenant(dev)`, which returns DEFAULT_TENANT ('default') for an
    untenanted device — so `_similar_incidents` would have skipped every row even
    after the key rename. Fields below mirror `_capture_incident_outcome` exactly.
    `seen` carries the source alert ids so the harvester doesn't re-add them.
    """
    t = now()
    rows = [
        {'source': 'operator', 'alert_id': _stable_hex('incmem', 1, nbytes=6),
         'event': 'metric_critical', 'kind': 'metric', 'severity': 'critical',
         'tenant': 'default', 'device_id': 'nc01', 'device_name': 'nextcloud.lab',
         'root_cause': 'Nextcloud preview cache filled /srv after a bulk photo '
                       'import — appdata previews had grown to 61 GB.',
         'recommended_action': 'Prune appdata previews and cap preview '
                               'generation in config.php.',
         'confidence': 'high',
         'resolution': 'resolved by alice',
         'resolved_at': t - 86400 * 26 + 5400, 'rating': 'up',
         'captured_at': t - 86400 * 26 + 5700},
        {'source': 'ai', 'alert_id': _stable_hex('incmem', 2, nbytes=6),
         'event': 'failed_unit', 'kind': 'failed_units', 'severity': 'medium',
         'tenant': 'default', 'device_id': 'gt01', 'device_name': 'gitea.lab',
         'root_cause': 'gitea.service failed to start after a package upgrade '
                       'moved the config out of /etc/gitea.',
         'recommended_action': 'Point the unit at the new config path and '
                               're-enable it.',
         'confidence': 'medium',
         'resolution': 'resolved by alice',
         'resolved_at': t - 86400 * 12 + 900, 'rating': 'up',
         'captured_at': t - 86400 * 12 + 1200},
        {'source': 'operator', 'alert_id': _stable_hex('incmem', 3, nbytes=6),
         'event': 'tls_expiry', 'kind': 'tls', 'severity': 'medium',
         'tenant': 'default', 'device_id': 'ng01', 'device_name': 'nginx.lab',
         'root_cause': 'ACME renewal stopped silently after the DNS provider '
                       'token was rotated; the hook kept failing auth.',
         'recommended_action': '',
         'confidence': '',
         'resolution': 'auto-resolved (recover event)',
         'resolved_at': t - 86400 * 40 + 1800, 'rating': None,
         'captured_at': t - 86400 * 40 + 2100},
    ]
    # v7.0.2: the three rows above are one per signature, and
    # MIN_PRECEDENT_SAMPLES is 2 — so a demo install showed the Autonomy page
    # refusing everything with `no_precedent`, which is the exact state this
    # release exists to fix. A seeder that cannot reach the feature's threshold
    # demonstrates the bug, not the fix.
    #
    # These four give ONE signature enough precedent to act on, and exercise
    # both capture sources v7.0.2 added: `fix_command`, which is the only
    # machine-checkable one and what `outcome_action` reads first, and
    # `source: 'autonomy'` — the loop's own verified action coming back as a
    # prior fix for the next one.
    rows += [
        {'source': 'operator', 'alert_id': _stable_hex('incmem', 4, nbytes=6),
         'event': 'failed_unit', 'kind': 'failed_units', 'severity': 'medium',
         'tenant': 'default', 'device_id': 'ng01', 'device_name': 'nginx.lab',
         'root_cause': 'nginx.service failed after a config edit left an '
                       'unclosed block; systemd retried until the start limit.',
         'recommended_action': '',
         'fix_command': 'svc:nginx:restart',
         'confidence': 'high',
         'resolution': 'resolved by alice',
         'resolved_at': t - 86400 * 9 + 600, 'rating': 'up',
         'captured_at': t - 86400 * 9 + 900},
        {'source': 'automation', 'alert_id': _stable_hex('incmem', 5, nbytes=6),
         'event': 'failed_unit', 'kind': 'failed_units', 'severity': 'medium',
         'tenant': 'default', 'device_id': 'jf01', 'device_name': 'jellyfin.lab',
         'root_cause': 'redis.service failed on boot before its data volume '
                       'had mounted.',
         'recommended_action': '',
         'fix_command': 'svc:redis:restart',
         'confidence': 'high',
         'resolution': 'automation rule "restart failed units" verified',
         'resolved_at': t - 86400 * 5 + 300, 'rating': 'up',
         'captured_at': t - 86400 * 5 + 480},
        {'source': 'autonomy', 'alert_id': _stable_hex('incmem', 6, nbytes=6),
         'event': 'failed_unit', 'kind': 'failed_units', 'severity': 'medium',
         'tenant': 'default', 'device_id': 'gt01', 'device_name': 'gitea.lab',
         'root_cause': 'postfix.service failed after a certificate renewal '
                       'replaced a file it reads at start.',
         'recommended_action': '',
         'fix_command': 'svc:postfix:restart',
         'confidence': 'high',
         'resolution': 'autonomy action approved and verified',
         'resolved_at': t - 86400 * 2 + 240, 'rating': 'up',
         'captured_at': t - 86400 * 2 + 420},
        {'source': 'operator', 'alert_id': _stable_hex('incmem', 7, nbytes=6),
         'event': 'metric_critical', 'kind': 'metric', 'severity': 'critical',
         'tenant': 'default', 'device_id': 'bk01', 'device_name': 'backup.lab',
         'root_cause': 'Borg cache under /root filled the root filesystem after '
                       'a repository check was interrupted.',
         'recommended_action': '',
         'fix_command': 'exec:borg compact /srv/borg',
         'confidence': 'medium',
         'resolution': 'resolved by alice',
         'resolved_at': t - 86400 * 3 + 1500, 'rating': 'up',
         'captured_at': t - 86400 * 3 + 1800},
    ]
    return {'outcomes': rows,
            'seen': [r['alert_id'] for r in rows],
            'last_run': t - 3600}


def build_roles() -> dict:
    """Custom RBAC roles.

    v6.4.3: unseeded, so the Users page said "No custom roles" on every demo —
    for a headline capability of the product. Field shape taken from
    `_clean_role_body`: a lowercase-slug name, permissions drawn from
    `_VALID_ROLE_PERMS`, and a scope whose type is one of `_RBAC_SCOPE_TYPES`.
    """
    return {'roles': [
        {'name': 'ops-oncall',
         'permissions': ['command', 'exec', 'reboot', 'services', 'containers'],
         'scope': {'type': 'all'},
         'description': 'Runs remediation on any host during a shift'},
        {'name': 'patcher',
         'permissions': ['patch', 'packages', 'scan'],
         'scope': {'type': 'groups', 'values': ['prod']},
         'description': 'Applies updates to production only'},
        {'name': 'lab-admin',
         'permissions': ['command', 'exec', 'script', 'reboot', 'shutdown',
                         'containers', 'services'],
         'scope': {'type': 'tags', 'values': ['lab']},
         'description': 'Full control of lab-tagged hosts, nothing else'},
    ]}


def build_autonomy_policy() -> dict:
    """The per-tenant safety envelope.

    The demo runs the default tenant in SHADOW, because shadow is what the
    feature is for: a page full of decisions to grade. Leaving it off would
    render an empty table on every demo instance and teach the wrong thing about
    what this does — the same blind-gate trap the v6.4.3 seeder work closed four
    times over.
    """
    return {'tenants': {'default': {
        'mode': 'shadow',
        # A realistic subset rather than everything: the point of the page is
        # that an operator chose these. The disk ladder is partial
        # so the demo shows the loop stepping past a rung it was not given.
        'allowed_actions': ['restart_service', 'start_service',
                            'restart_container', 'start_container',
                            'clear_journal', 'rotate_logs', 'clear_cache',
                            'resync_clock'],
        'max_blast_radius': 3,
        'require_verified_backup': True,
        'require_window': True,
        # v7.0.2: on, like the shipped default — the demo's receipts include
        # `no_precedent` refusals and they have to be honest about why.
        'require_precedent': True,
        'max_actions_per_hour': 3,
        'approval_for_destructive': True,
    }}}


def build_autonomy_receipts() -> dict:
    """Decisions the loop reached — the demo's whole point.

    An intentional spread of verdicts, because a page showing only refusals reads
    as broken and a page showing only actions reads as reckless. Each carries the
    precedent and blast radius that justified it, exactly as the real receipt
    does.
    """
    t0 = now()
    # Every receipt carries an id: it is the delete key the Receipts page uses,
    # and rows written before ids existed cannot be removed one at a time.
    _rid = iter(range(0x51d0, 0x5200))
    R = []
    R.append({'id': 'rcpt_demo%06x' % next(_rid), 'ts': t0 - 900, 'tenant': 'default', 'device_id': 'ng01',
              'device_name': 'nginx.lab', 'trigger': 'failed_unit',
              'action': 'restart_service', 'command': 'svc:restart:nginx.service',
              'verdict': 'shadow', 'reason': 'ok',
              'blast_radius': {'device_id': 'ng01', 'score': 2, 'raw': 2,
                               'monitors': 2, 'containers': 0,
                               'status_services': 0, 'peers': 0,
                               'redundant': False, 'group_size': 1},
              'precedent': {'confidence': 1.0, 'samples': 4,
                            'action': 'systemctl restart nginx'},
              'dry_run': 'not-run', 'outcome': None, 'verified': None})
    R.append({'id': 'rcpt_demo%06x' % next(_rid), 'ts': t0 - 5400, 'tenant': 'default', 'device_id': 'nc01',
              'device_name': 'nextcloud.lab', 'trigger': 'server_disk_low',
              'action': 'clear_journal',
              'command': 'exec:journalctl --vacuum-time=3d',
              'verdict': 'refuse', 'reason': 'blast_radius',
              'blast_radius': {'device_id': 'nc01', 'score': 9, 'raw': 9,
                               'monitors': 3, 'containers': 4,
                               'status_services': 2, 'peers': 0,
                               'redundant': False, 'group_size': 1},
              'precedent': {'confidence': 0.83, 'samples': 6,
                            'action': 'vacuum the journal'},
              'dry_run': 'not-run', 'outcome': None, 'verified': None})
    R.append({'id': 'rcpt_demo%06x' % next(_rid), 'ts': t0 - 9000, 'tenant': 'default', 'device_id': 'nc01',
              'device_name': 'nextcloud.lab', 'trigger': 'container_restarting',
              'action': 'restart_container',
              'command': 'container:docker:restart:app',
              'verdict': 'shadow', 'reason': 'ok',
              'blast_radius': {'device_id': 'nc01', 'score': 1, 'raw': 3,
                               'monitors': 1, 'containers': 2,
                               'status_services': 0, 'peers': 0,
                               'redundant': True, 'group_size': 3},
              'precedent': {'confidence': 1.0, 'samples': 3,
                            'action': 'restart the app container'},
              'dry_run': 'not-run', 'outcome': None, 'verified': None})
    R.append({'id': 'rcpt_demo%06x' % next(_rid), 'ts': t0 - 14400, 'tenant': 'default', 'device_id': 'gt01',
              'device_name': 'gitea.lab', 'trigger': 'failed_unit',
              'action': 'restart_service', 'command': 'svc:restart:gitea.service',
              'verdict': 'refuse', 'reason': 'no_precedent',
              'blast_radius': {'device_id': 'gt01', 'score': 1, 'raw': 1,
                               'monitors': 1, 'containers': 0,
                               'status_services': 0, 'peers': 0,
                               'redundant': False, 'group_size': 1},
              'precedent': {'confidence': 0.0, 'samples': 0, 'action': ''},
              'dry_run': 'not-run', 'outcome': None, 'verified': None})
    R.append({'id': 'rcpt_demo%06x' % next(_rid), 'ts': t0 - 21600, 'tenant': 'default', 'device_id': 'ng01',
              'device_name': 'nginx.lab', 'trigger': 'server_disk_low',
              'action': 'rotate_logs',
              'command': 'exec:logrotate -f /etc/logrotate.conf',
              'verdict': 'refuse', 'reason': 'outside_window',
              'blast_radius': {'device_id': 'ng01', 'score': 2, 'raw': 2,
                               'monitors': 2, 'containers': 0,
                               'status_services': 0, 'peers': 0,
                               'redundant': False, 'group_size': 1},
              'precedent': {'confidence': 0.9, 'samples': 5,
                            'action': 'vacuum the journal'},
              'dry_run': 'not-run', 'outcome': None, 'verified': None})
    R.append({'id': 'rcpt_demo%06x' % next(_rid), 'ts': t0 - 26000, 'tenant': 'default', 'device_id': 'mbp01',
              'device_name': 'mette-macbook', 'trigger': 'failed_unit',
              'action': 'restart_service', 'command': '',
              'verdict': 'refuse', 'reason': 'unsupported_platform',
              'blast_radius': {'device_id': 'mbp01', 'score': 0, 'raw': 0,
                               'monitors': 0, 'containers': 0,
                               'status_services': 0, 'peers': 0,
                               'redundant': False, 'group_size': 1},
              'precedent': {'confidence': 1.0, 'samples': 3,
                            'action': 'restart the unit'},
              'dry_run': 'not-run', 'outcome': None, 'verified': None})
    R.append({'id': 'rcpt_demo%06x' % next(_rid), 'ts': t0 - 33000, 'tenant': 'default',
              'device_id': 'pi1', 'device_name': 'pihole.lab',
              'trigger': 'resolver_unhealthy', 'action': 'flush_dns_cache',
              'command': 'exec:resolvectl flush-caches',
              'verdict': 'shadow', 'reason': 'ok',
              'blast_radius': {'device_id': 'pi1', 'score': 1, 'raw': 1,
                               'monitors': 1, 'containers': 0,
                               'status_services': 0, 'peers': 0,
                               'redundant': False, 'group_size': 1},
              'precedent': {'confidence': 1.0, 'samples': 3,
                            'action': 'exec:resolvectl flush-caches'},
              'dry_run': 'not-run', 'outcome': None, 'verified': None})
    R.append({'id': 'rcpt_demo%06x' % next(_rid), 'ts': t0 - 30000, 'tenant': 'default', 'device_id': 'nc01',
              'device_name': 'nextcloud.lab', 'trigger': 'service_down',
              'action': 'restart_service', 'command': '',
              'verdict': 'refuse', 'reason': 'missing_parameter',
              'blast_radius': {'device_id': 'nc01', 'score': 9, 'raw': 9,
                               'monitors': 3, 'containers': 4,
                               'status_services': 2, 'peers': 0,
                               'redundant': False, 'group_size': 1},
              'precedent': {'confidence': 0.8, 'samples': 5,
                            'action': 'restart the unit'},
              'dry_run': 'not-run', 'outcome': None, 'verified': None})
    return {'receipts': R, 'last_run': t0 - 300}


def build_tenants() -> dict:
    """The tenant registry.

    v6.4.3: unseeded, because until this release tenants could only be created
    over the API and the demo had no reason to hold any. Settings → Security →
    Tenants now renders them, so an unseeded store means the new panel shows one
    built-in row on every demo instance — and the rendered gates, which measure
    the SEEDED instance, would be looking at a list that never grows.

    Isolation stays OFF (`tenancy_enforced` is not set here). These are records
    an operator can see and manage; nothing is partitioned by them unless the
    switch above the panel is turned on .

    Field shape from `handle_tenants_list` / `handle_tenant_create`: the
    built-in default plus generated `tn_` ids, one suspended so the status pill
    and the Activate action both have something to show.
    """
    t0 = now()
    return {
        'default': {'name': 'Default', 'status': 'active', 'created': 0,
                    'builtin': True},
        'tn_northwind01': {'name': 'Northwind Trading', 'status': 'active',
                           'created': t0 - 86400 * 210, 'created_by': 'alice'},
        'tn_umbrella002': {'name': 'Umbrella Logistics', 'status': 'active',
                           'created': t0 - 86400 * 95, 'created_by': 'alice'},
        'tn_hartwell003': {'name': 'Hartwell Clinic', 'status': 'suspended',
                           'created': t0 - 86400 * 40, 'created_by': 'bob'},
    }


def build_query_templates() -> dict:
    """Saved fleet-query templates — the Data Explorer's "No saved queries yet".

    v7.0.2: these carried {id, name, description, created_by, created_at} and
    the store's only real producer, handle_query_template_create, writes
    {id, name, kind, entity, where, params, sort, sort_desc, visibility, owner,
    created, tenant}. No user action can create the old shape — that handler
    REFUSES a predicate template whose entity is not in _QE_ENTITIES. So the
    Data Explorer printed the literal "(undefined)" beside all four names, and
    every Run button 400'd with "unknown entity: ''" because the record had no
    entity to put in the request.

    `entity` must be one of _QE_ENTITIES (devices / cves / drift) and every
    field named in a `where` predicate must be in that entity's field
    allowlist — _QE_DEVICE_FIELDS / _QE_CVE_FIELDS / _QE_DRIFT_FIELDS —
    or query_engine.validate_predicate rejects it. The ops are the
    query_engine._OPS set: eq/ne/gt/gte/lt/lte/contains/in/exists.
    """
    rows = [
        ('qt1', 'devices', 'Unencrypted disks',
         'Hosts whose root volume reports no LUKS/BitLocker/FileVault',
         {'field': 'disk_encrypted', 'op': 'eq', 'value': False},
         'name', False),
        ('qt2', 'devices', 'Reboot pending',
         'Hosts that have asked for a reboot and are still up',
         {'and': [{'field': 'reboot_required', 'op': 'eq', 'value': True},
                  {'field': 'online', 'op': 'eq', 'value': True}]},
         'name', False),
        ('qt3', 'cves', 'Critical CVEs with a fix available',
         'Where patching would actually help right now',
         {'and': [{'field': 'severity', 'op': 'eq', 'value': 'critical'},
                  {'field': 'fixed_version', 'op': 'exists'},
                  {'field': 'ignored', 'op': 'ne', 'value': True}]},
         'device_name', False),
        ('qt4', 'drift', 'Config files that have drifted',
         'Watched files whose current hash no longer matches the baseline',
         {'field': 'drifted', 'op': 'eq', 'value': True},
         'device_name', False),
    ]
    return {qid: {'id': qid, 'name': name, 'kind': 'predicate',
                  'entity': entity, 'where': where, 'params': {},
                  'sort': sort, 'sort_desc': sort_desc,
                  'description': desc,
                  'visibility': 'shared', 'owner': 'alice',
                  'created': now() - 86400 * (i + 2),
                  'tenant': 'default'}
            for i, (qid, entity, name, desc, where, sort, sort_desc)
            in enumerate(rows)}


def build_log_rules_global() -> dict:
    """Fleet-wide log alert rules — the Logs page's "No per-device rules"."""
    now = int(time.time())
    return {'rules': [
        # `threshold` is how many matching lines raise the alert; the Logs page prints it as "≥ N" and printed "≥ undefined"
        # for rules that had none. created_by / created_at are what the rule form stores.
        {'id': 'lr-oom', 'name': 'Kernel OOM killer',
         'pattern': 'Out of memory: Killed process', 'severity': 'critical', 'threshold': 1,
         'unit': 'kernel', 'enabled': True, 'created': now - 86400 * 30,
         'created_by': 'alice', 'created_at': now - 86400 * 30},
        {'id': 'lr-sshd', 'name': 'SSH root login attempt',
         'pattern': 'Failed password for root', 'severity': 'warning', 'threshold': 5,
         'unit': 'sshd', 'enabled': True, 'created': now - 86400 * 21,
         'created_by': 'alice', 'created_at': now - 86400 * 21},
        {'id': 'lr-disk', 'name': 'Filesystem remounted read-only',
         'pattern': 'Remounting filesystem read-only', 'severity': 'critical', 'threshold': 1,
         'unit': 'kernel', 'enabled': True, 'created': now - 86400 * 14,
         'created_by': 'alice', 'created_at': now - 86400 * 14},
        # 8.0.2: a rule on the Windows event log, as the Add rule dialog's "Failed logons" template saves it (unit, pattern, threshold, severity, template) and the server stores it
        _demo_event_rule(),
    ]}


def build_netscan_schedules() -> dict:
    """Scheduled LAN discovery — the Scans page's "No scheduled LAN discovery".

    Fields taken from `handle_netscan_schedules`, which reads name, subnet,
    device_id, interval_minutes, enabled, last_run and created_by.
    """
    now = int(time.time())
    rows = [
        ('ns1', 'Office LAN nightly', '10.0.0.0/24', 'pi1', 1440, True),
        ('ns2', 'Lab VLAN hourly',    '10.0.9.0/24', 'pi1', 60,   True),
        ('ns3', 'DMZ weekly',         '192.168.7.0/24', 'fw01', 10080, False),
    ]
    return {sid: {'id': sid, 'name': name, 'subnet': subnet,
                  'device_id': dev, 'interval_minutes': mins,
                  'enabled': on, 'created_by': 'alice',
                  'last_run': now - 3600 * (i + 2)}
            for i, (sid, name, subnet, dev, mins, on) in enumerate(rows)}


def build_patch_snapshots() -> dict:
    """Patch-set snapshots — the Patch snapshots page rendered two empty states.

    Fields from `handle_patch_snapshots`: name, created, created_by,
    entry_count, promoted_tag.
    """
    now = int(time.time())
    rows = [
        ('ps1', '2026-08 baseline',        412, 'stable'),
        ('ps2', '2026-07 baseline',        398, 'stable'),
        ('ps3', 'pre-kernel-6.11 rollback', 401, ''),
    ]
    return {sid: {'id': sid, 'name': name, 'created': now - 86400 * (i * 21 + 5),
                  'created_by': 'alice', 'entry_count': n, 'promoted_tag': tag}
            for i, (sid, name, n, tag) in enumerate(rows)}


def build_remediations() -> dict:
    """Auto-remediation attempt ledger — the Automations page said "No
    auto-remediation attempts yet".

    mixed: a success, a failure and a still-verifying attempt. A
    ledger showing only successes teaches an operator nothing about what the
    page is for.
    """
    now = int(time.time())
    rows = [
        ('rm1', 'ng01', 'nginx.lab',    'service_down', 'restart nginx.service',
         'ok',        'verified', 4200),
        ('rm2', 'jf01', 'jellyfin.lab', 'container_stopped',
         'docker compose up -d', 'ok', 'verified', 26000),
        ('rm3', 'pmx01', 'proxmox.lab', 'disk_predict_fail',
         'zpool clear tank', 'failed', 'failed', 91000),
        ('rm4', 'pi1',  'pihole.lab',   'service_down', 'restart pihole-FTL',
         'ok', 'verifying', 600),
    ]
    return {rid: {'id': rid, 'device_id': dev, 'device_name': name,
                  'trigger_event': ev, 'action': action, 'result': result,
                  'verify_state': verify, 'ts': now - ago, 'actor': 'auto'}
            for rid, dev, name, ev, action, result, verify, ago in rows}


# Maps file basename → builder. Each builder returns the JSON-able payload.
BUILDERS = {
    'users.json':            build_users,
    # v6.4.3: three stores that backed visible, empty pages.
    'roles.json':            build_roles,
    'autonomy_policy.json':   build_autonomy_policy,
    'autonomy_receipts.json': build_autonomy_receipts,
    'tenants.json':          build_tenants,
    'query_templates.json':  build_query_templates,
    'log_rules_global.json': build_log_rules_global,
    'netscan_schedules.json': build_netscan_schedules,
    'patch_snapshots.json':  build_patch_snapshots,
    'remediations.json':     build_remediations,
    'devices.json':          build_devices,
    'hardware.json':         build_hardware,
    'metrics_history.json':  build_metrics_history,
    'metrics.json':           build_metrics,
    'containers.json':       build_containers,
    'monitor_history.json':  build_monitor_history,
    'cve_findings.json':     build_cve_findings,
    'kev_epss.json':         build_kev_epss,
    'packages.json':         build_packages,
    'cmdb.json':             build_cmdb,
    'history.json':          build_history,
    'audit_log.json':        build_audit_log,
    'tls_targets.json':      build_tls_targets,
    'tls_results.json':      build_tls_results,
    'config.json':           build_config,
    'links.json':            build_links,
    # v2.2.0 demo content
    'scripts.json':          build_scripts,
    'batch_jobs.json':       build_batch_jobs,
    'log_watch.json':        build_log_watch,
    # v3.0.2 demo content
    'self_backup_state.json':      build_self_backup_state,
    'ignored_items.json':          build_ignored_items,
    'acme_state.json':             build_acme_state,
    'port_baseline.json':          build_port_baseline,
    'ssh_key_baseline.json':       build_ssh_key_baseline,
    'brute_force.json':            build_brute_force,
    'proxmox_snapshot_cache.json': build_proxmox_snapshot_cache,
    'uptime.json':                 build_uptime,
    # v3.5.0 demo content
    'sites.json':                  build_sites,
    'backup_jobs.json':            build_backup_jobs,
    # v3.6.0 demo content
    'autopatch_policies.json':     build_autopatch,
    'av_status.json':              build_av_status,
    'proxmox_backup_cache.json':   build_proxmox_backups,
    # v3.7.0 demo content
    'ansible_playbooks.json':      build_ansible,
    'pending_confirmations.json':  build_confirmations,
    # v3.2.x / v3.4.1 dashboard content
    'alerts.json':                 build_alerts,
    'sshgw_sessions.json':         build_sshgw_sessions,
    'sshgw_state.json':            build_sshgw_state,
    'ip_intel.json':               build_ip_intel,
    'ip_intel_intake.json':        build_ip_intel_intake,
    'fleet_events.json':           build_fleet_events,
    'drift_state.json':            build_drift,
    'health_history.json':         build_health_history,
    # v3.11.0 / v3.13.0 demo content
    'software_policy.json':        build_software_policy,
    'software_violations.json':    build_software_violations,
    # ── coverage fill: previously-unseeded subsystems (v3.x → v4.7.0) ──
    # v4.7.0 homelab software integrations
    'integrations_state.json':     build_integrations_state,
    # network / agentless
    'snmp_data.json':              build_snmp_data,
    'speedtest.json':              build_speedtest,
    'discovery.json':              build_discovery,
    'tunnels.json':                build_tunnels,
    'satellites.json':             build_satellites,
    'satellite_monitors.json':     build_host_monitor_results,
    # security / scan / compliance
    'secret_findings.json':        build_secret_findings,
    'after_hours_hits.json':       build_after_hours_hits,
    'scans.json':                  build_scans,
    'scan_targets.json':           build_scan_targets,
    'compliance_history.json':     build_compliance_history,
    'apikeys.json':                build_apikeys,
    # service monitoring / images / stacks / custom scripts / SMART trend
    'services.json':               build_services,
    'service_history.json':        build_service_history,
    'image_updates.json':          build_image_updates,
    'compose_stacks.json':         build_compose_stacks,
    'helm.json':                   build_helm,
    'gitops_state.json':           build_gitops_state,
    'custom_scripts.json':         build_custom_scripts,
    'business_services.json':      build_business_services,
    'scoped_credentials.json':     build_scoped_credentials,
    'business_service_state.json': build_business_service_state,
    'business_service_history.json': build_business_service_history,
    'smart_history.json':          build_smart_history,
    'diskio_history.json':         build_diskio_history,
    'cputime_history.json':        build_cputime_history,
    'patch_previews.json':         build_patch_previews,
    'repo_inventory.json':         build_repo_inventory,
    'traffic.json':                build_traffic,
    'detections.json':             build_detections,
    'aihunt.json':                 build_ai_hunt,
    'news_watch.json':             build_news_watch,
    'gpu_history.json':            build_gpu_history,
    'thermal_history.json':        build_thermal_history,
    'thermal_rollup.json':         build_thermal_rollup,
    'dmarc_targets.json':          build_dmarc_targets,
    'dmarc_results.json':          build_dmarc_results,
    'ip_reputation_targets.json':  build_ip_reputation_targets,
    'ip_reputation_results.json':  build_ip_reputation_results,
    'resolver_health_targets.json': build_resolver_health_targets,
    'resolver_health_results.json': build_resolver_health_results,
    # runbooks / automation / maintenance / inbound webhooks / misc
    'runbooks.json':               build_runbooks,
    'automation_rules.json':       build_automation_rules,
    'maintenance.json':            build_maintenance,
    'inbound_webhooks.json':       build_inbound_webhooks,
    'cmd_library.json':            build_cmd_library,
    'ai_usage.json':               build_ai_usage,
    'rollouts.json':               build_rollouts,
    # v5.1–v5.6 opt-in subsystems (enabled in build_config so the demo shows
    # them populated instead of an empty "not configured" page).
    'tickets.json':                build_tickets,
    'contacts.json':               build_contacts,
    'kb.json':                     build_kb,
    'blueprints.json':             build_blueprints,
    'time_entries.json':           build_time_entries,
    'billing.json':                build_billing,
    'invoices.json':               build_invoices,
    'timesheet_watch.json':        build_timesheet_watch,
    'vpn.json':                    build_vpn,
    'schedule.json':               build_schedule,
    'calendar.json':               build_calendar,
    'dmarc_reports.json':          build_dmarc_reports,
    'alert_mutes.json':            build_alert_mutes,
    'app_catalog_custom.json':     build_app_catalog_custom,
    'scan_schedules.json':         build_scan_schedules,
    'scap.json':                   build_scap,
    # ── v6.1.0 coverage fill ──────────────────────────────────────────────
    'tasks.json':                  build_tasks,
    'racks.json':                  build_racks,
    'subnets.json':                build_subnets,
    'device_profiles.json':        build_device_profiles,
    'smart_groups.json':           build_smart_groups,
    'backup_state.json':           build_backup_state,
    'mailflow_state.json':         build_mailflow_state,
    'ct_watch.json':               build_ct_watch,
    'patch_age.json':              build_patch_age,
    'image_cves.json':             build_image_cves,
    'cve_campaigns.json':          build_cve_campaigns,
    'lldp_neighbors.json':         build_lldp_neighbors,
    'sudo_log.json':               build_sudo_log,
    'incidents.json':              build_incidents,
    'commands.json':               build_commands,
    'update_logs.json':            build_update_logs,
    # ── v6.2.3 coverage fill ──────────────────────────────────────────────
    'webhook_log.json':            build_webhook_log,
    'webhook_dlq.json':            build_webhook_dlq,
    'ipam_state.json':             build_ipam_state,
    'snmp_traps.json':             build_snmp_traps,
    'quotes.json':                 build_quotes,
    'pii_findings.json':           build_pii_findings,
    'disk_usage.json':             build_disk_usage,
    'wan_state.json':              build_wan_state,
    'portal_ticket_queue.json':    build_portal_ticket_queue,
    # ── v6.4.1 coverage fill ──────────────────────────────────────────────
    'kmip.json':                   build_kmip,
    'kmip_objects.json':           build_kmip_objects,
    'kmip_log.json':               build_kmip_log,
    'flow.json':                   build_flow,
    'flow_deps.json':              build_flow_deps,
    'report_archive.json':         build_report_archive,
    'incident_memory.json':        build_incident_memory,
    # ── 8.0.2: the stores behind the enrolment list, the mean time to patch and the failing mark ───────
    # (the software of the Windows host and the Mac, the policy rules and the metering rules are in stores above)
    'enrollment_tokens.json':      build_enrollment_tokens,
    'patch_done.json':             build_patch_done,
    'notify_health.json':          build_notify_health,
    # ── 8.0.2, second half: what starts by itself on the Windows host (the rest is in stores above) ───
    'persistence.json':            build_persistence,
    'winapp_cves.json':            build_winapp_cves,
}


def main():
    p = argparse.ArgumentParser(description='Seed the RemotePower data dir with a fake homelab')
    p.add_argument('--data-dir', default=str(DEFAULT_DATA_DIR),
                   help=f'Where to write JSON files (default: {DEFAULT_DATA_DIR})')
    p.add_argument('--apply', action='store_true',
                   help='Actually write the files (default is dry-run)')
    p.add_argument('--quiet', action='store_true',
                   help='Suppress per-file output (useful for cron)')
    p.add_argument('--look', choices=('classic', 'pilot'), default=None,
                   help=f"The default look of the seeded instance (default: pilot for {DEFAULT_DATA_DIR}, the public demo's own directory, and classic for any other).")
    p.add_argument('--typeface', choices=('system', 'b612'), default=None,
                   help=f"The default typeface of the seeded instance (default: b612 for {DEFAULT_DATA_DIR}, and system for any other).")
    # Undocumented escape hatch for the rare empty-but-protected-path case.
    # It can NEVER bypass the real-accounts check — see _guard_demo_target.
    p.add_argument('--i-know-this-is-not-a-demo-dir', dest='override',
                   action='store_true', help=argparse.SUPPRESS)
    args = p.parse_args()

    target = Path(args.data_dir)
    # Let path-bearing builders (build_config's backup_path) point into the
    # dir actually being seeded, not the compile-time default.
    global TARGET_DIR, DEMO_LOOK, DEMO_TYPEFACE
    TARGET_DIR = target
    DEMO_LOOK, DEMO_TYPEFACE = resolve_look(args.look, args.typeface, target)
    print(f"Target data dir: {target.resolve() if target.exists() else target}")
    print(f"Default look and typeface: {DEMO_LOOK}, {DEMO_TYPEFACE}")
    if not args.apply:
        print(f"Dry-run. Would write {len(BUILDERS)} files to {target}/")
        for name in BUILDERS:
            print(f"  {target}/{name}")
        # Surface the guard verdict in the dry-run too, so operators see it
        # before they reach for --apply.
        ok, reason = _guard_demo_target(target, override=args.override)
        if not ok:
            print(f"\n⚠ --apply WOULD BE BLOCKED: {reason}")
        print("\nRe-run with --apply to actually write.")
        return 0

    # Safety guard: never let --apply clobber a production data dir.
    ok, reason = _guard_demo_target(target, override=args.override)
    if not ok:
        sys.stderr.write(
            "\nREFUSING TO SEED — this does not look like a demo data dir.\n"
            f"  {reason}\n\n"
            "Seeding writes FAKE data and would overwrite whatever is there.\n")
        return 2

    target.mkdir(parents=True, exist_ok=True)

    # When run as root, write the files owned by whoever owns the data dir (the
    # CGI user, e.g. www-data) — otherwise they end up root:root mode 600, the
    # server process can't read them, and it falls back to its default admin so
    # the instance looks un-seeded (devices empty, demo/demo login missing).
    _own_uid = _own_gid = -1
    try:
        if hasattr(os, 'geteuid') and os.geteuid() == 0:
            _st = target.stat()
            if _st.st_uid != 0:        # dir belongs to a service user — match it
                _own_uid, _own_gid = _st.st_uid, _st.st_gid
                print(f"Running as root; writing files owned by uid={_own_uid} "
                      f"(the data dir's owner) so the server can read them.")
    except OSError:
        pass

    def _fix_owner(p):
        if _own_uid >= 0:
            try:
                os.chown(str(p), _own_uid, _own_gid)
            except OSError:
                pass

    for name, builder in BUILDERS.items():
        path = target / name
        data = builder()
        # We don't go through the api.save() helper because we want the
        # script to be standalone — no api.py import needed. Atomic
        # rename mimics what api.save() does.
        tmp = path.with_name(path.name + '.tmp.' + str(os.getpid()))
        with tmp.open('w') as f:
            json.dump(data, f, indent=2)
        os.replace(str(tmp), str(path))
        try:
            os.chmod(str(path), 0o600)
        except OSError:
            pass
        _fix_owner(path)
        if not args.quiet:
            print(f"  ✓ {path}")

    # Mark this dir as a sanctioned demo target so future (e.g. cron) re-seeds
    # pass the guard without manual intervention.
    try:
        (target / DEMO_MARKER).write_text(
            'This dir is a RemotePower DEMO data dir, seeded with fake data by '
            'seed-demo-data.py. Do not point a production server at it.\n')
        _fix_owner(target / DEMO_MARKER)
    except OSError:
        pass

    if not args.quiet:
        print(f"\n✓ Seeded {len(BUILDERS)} files in {target}/")
        print("\nLogin: demo / demo (viewer role)")
        print("Set RP_READ_ONLY=1 in the gunicorn (remotepower-wsgi-demo) unit's "
              "environment to enforce read-only.")
    return 0


if __name__ == '__main__':
    sys.exit(main())
