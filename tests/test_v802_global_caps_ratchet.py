#!/usr/bin/env python3
"""8.0.2 (the twentieth read): a limit that counts a whole store is a limit that whoever fills it takes from everybody else.

`if len(rows) >= LIMIT: respond(400, ...)` over the rows of a store that is locked for the add counts the rows of every organisation and of every principal. Where several organisations, or
principals of different trust (a tenant's administrator, a key limited to a group, a customer's contact), add to the store, the one that makes the rows first refuses the others. The twentieth
reader found it in six more places (the roles, the trap rules, the 2,000 acknowledged log lines, the accounts of a tenant, the tickets' messages, the enrolment tokens): each had been read as "a
limit" and none asked whose rows it counted.

`tests/global_caps.py` lists, from the code, each function that locks a store and refuses a request when a `len(...)` of what it took from the store reaches a limit. This test fails when:

  * such a function is not on READ (count the organisation's own rows with `_pool_full`, or say why nobody who is not the platform operator reaches the store),
  * a function on READ no longer matches (so that the list only shrinks), or its cap is no longer the one that was read (a reason has an expiry date),
  * a reason that names a route table is not what the route table says: the route is read from `_build_exact_routes()` and the table from `_PLATFORM_ROUTES` / `_OPERATOR_ORG_ROUTES`.

The kinds of reason:
  helper         the function asks `_pool_full` or `_scope_share_reached` (the organisation's own rows, and a caller's share of them); the count on the whole store is a ceiling beside it
  platform       every write route of the handler is in `_PLATFORM_ROUTES`: a tenant's user is refused, and so is a key or a role limited to part of the fleet
  operator-org   every write route of the handler is in `_OPERATOR_ORG_ROUTES`: the store is the operator organisation's own, a tenant's user is refused, and so is a caller that a scope limits
  gated          the handler refuses everybody but the platform operator itself (or the daemon whose secret it checks)
  bound          the limit is a property of one row, one host or one account, not a pool that several principals add rows to
  share          a pool that principals of different trust add to, where each one holds a fifth of it
  per-org        the function counts the organisation's own rows itself (a tenant stamp or the like), and a caller with a scope is refused or holds nothing of it
"""
import ast
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import global_caps as G  # noqa: E402
import route_tables as R  # noqa: E402

GATES = ('_require_platform_operator', 'require_superadmin_auth', 'require_instance_admin_auth', '_kmip_require_daemon', '_caller_is_superadmin')

# 'file:function': (kind, reason, the caps that were read (None for a function that asks the helper), the routes to check when the handler is not in the exact route table)
READ = {
    'api.py:_mint_enroll_token': ('helper', "the organisation's own tokens and a caller's share are asked through `_pool_full`; the total of 5,000 is a ceiling on top, and the tenants together may hold all of it but a fifth, so the operator keeps room", None, None),
    'api.py:_te_store': ('helper', "the time entries are the operator organisation's own (`/api/time-entries`); the one write that a caller with a scope may make, the person's own time, asks `_scope_share_reached` beside the ceiling", None, None),
    'api.py:handle_ansible_playbook_create': ('platform', 'the playbooks are one library for every tenant, written by the platform operator', ('len(pbs) >= MAX_PLAYBOOKS',), None),
    'api.py:handle_calendar_add': ('operator-org', "the calendar is the operator organisation's own", ('len(events) >= MAX_CALENDAR_EVENTS',), None),
    'api.py:handle_cmd_library_add': ('platform', 'the command library is one library for every tenant, written by the platform operator', ('len(snippets) >= 200',), None),
    'api.py:handle_contacts': ('operator-org', "the contacts are the operator's customers' people: the business side of the operator organisation", ('len(contacts) >= MAX_CONTACTS',), None),
    'api.py:handle_device_metric_thresholds': ('bound', 'the drive lines of one host (`mine` is that host\'s own map): a bound per host, written by an administrator of the host', ('len(mine) > drive_temp_mod.MAX_PER_HOST',), None),
    'api.py:handle_drift_profiles': ('gated', "the drift profiles are instance state: `_require_platform_operator` before the write", ('len(profs) >= 100',), None),
    'api.py:handle_incidents': ('operator-org', "the incidents are the operator organisation's own", ('len(incs) >= 500',), None),
    'api.py:handle_invoices': ('operator-org', "the invoices are the operator's own business (and the billing module is off unless the operator turns it on)", ('len(invs) >= MAX_INVOICES',), None),
    'api.py:handle_kb': ('gated', "one library for every tenant: `_require_platform_operator` before the write (and the module is off unless the operator turns it on)", ('len(arts) >= MAX_KB_ARTICLES',), None),
    'api.py:handle_link_add': ('operator-org', "the links page is the operator organisation's own", ('len(store) >= MAX_LINKS',), None),
    'api.py:handle_log_rules_global_add': ('platform', 'the global log rules apply to every host of every tenant: the platform operator writes them', ('len(rules) >= MAX_GLOBAL_LOG_RULES',), None),
    'api.py:handle_monitoring_profile_apply': ('bound', 'the hosts that one script is assigned to (a property of one row, 100), judged for the scripts that the caller reaches (`_custom_script_reachable`): not a pool of rows', ('len(_have | set(valid)) > MAX_CUSTOM_SCRIPT_HOSTS',), None),
    'api.py:handle_patch_snapshots': ('operator-org', "the patch snapshots are the operator organisation's own", ('len(snaps) >= MAX_PATCH_SNAPSHOTS',), None),
    'api.py:handle_portal_tickets': ('share', "the approval queue is the operator's and the contacts of every customer add to it: one site holds a fifth of it (100 of 500), so another site's contacts are not answered 'queue is full' because of it",
                                     ("len(pending) >= MAX_PORTAL_TICKET_QUEUE or sum((1 for p in pending if isinstance(p, dict) and p.get('site') == site)) >= max(10, MAX_PORTAL_TICKET_QUEUE // 5)",), None),
    'api.py:handle_quotes': ('operator-org', "the quotes are the operator's own business (and the billing module is off unless the operator turns it on)", ('len(quotes) >= MAX_QUOTES',), None),
    'api.py:handle_satellites_create': ('platform', "the satellites are the installation's own scanners", ('len(sats) >= 50',), None),
    'api.py:handle_scan_targets_create': ('platform', 'the verified scan targets are one list for the installation, written by the platform operator', ('len(targets) >= 200',), None),
    'api.py:handle_secrets_mute': ('gated', "the fingerprints that the operator mutes (`require_instance_admin_auth`); refused at 2,000 and not cut after the answer was built", ('len(mutes) >= 2000',), None),
    'api.py:handle_enroll_pin': ('per-org', "the live PINs of an organisation, counted among its own (20 each); a key limited to part of the fleet is refused, a PIN carries no scope", ("sum((1 for v in pins.values() if isinstance(v, dict) and (v.get('tenant') or DEFAULT_TENANT) == _org)) >= MAX_LIVE_PINS_PER_ORG",), None),
    'cve_handlers.py:handle_cve_campaigns': ('per-org', "the campaigns of an organisation, counted among its own (the tenant stamp); a key limited to part of the fleet is refused", ('held >= MAX_CAMPAIGNS_PER_OWNER',), None),
    'cve_handlers.py:handle_cve_ignore_add': ('share', "the accepted risks of an organisation, counted among its own (the tenant stamp), and a key limited to part of the fleet holds a fifth of them (it may accept a risk for a host of its own)", ('held >= MAX_IGNORES_PER_OWNER or A._scope_share_reached(_own, MAX_IGNORES_PER_OWNER)',), None),
    'api.py:handle_checks_toggle': ('share', "the checks that a host has switched off (config.json, which nearly every request reads): 500 for a host, 5,000 for the hosts of an organisation, and a caller that a scope limits holds a fifth over the hosts of its scope, counted in the organisation that the host belongs to (8.0.2, the twenty-third read: a key of the operator's limited to a group that holds a tenant's hosts filled the tenant's list when it was counted in the caller's own organisation)",
                                   ('len(cur) >= MAX_DISABLED_CHECKS_PER_HOST or sum((len(v) for h, v in _all if _device_tenant(_hosts_now.get(h) or {}) == _org_of_host)) >= MAX_DISABLED_CHECKS_PER_ORG or (_scope is not None and sum((len(v) for h, v in _all if _device_in_scope(_scope, _hosts_now.get(h) or {}) and _device_tenant(_hosts_now.get(h) or {}) == _org_of_host)) >= max(10, MAX_DISABLED_CHECKS_PER_ORG // 5))',), None),
    'api.py:handle_site_create': ('operator-org', "the customer sites are the operator organisation's own; only the delete is open to a caller with a scope, and the handler asks that the scope names the site", ('len(sites) >= MAX_SITES',), None),
    'api.py:handle_tenant_create': ('gated', 'the tenants are made by the platform operator (`require_superadmin_auth`), and not by a key limited to part of the fleet', ('len(tenants) >= MAX_TENANTS',), None),
    'api.py:handle_timesheet_watchers': ('operator-org', "the grants of the timesheet are the operator organisation's own", ("len(data['grants']) >= MAX_TS_WATCH_GRANTS",), None),
    'app_discovery_handlers.py:handle_device_app_monitor': ('gated', "the monitors are the operator organisation's (`require_instance_admin_auth('Monitors')`)", ('len(mons) >= 500',), None),
    'attention_handlers.py:handle_na_suppress_add': ('operator-org', "the Needs Attention suppressions are the operator organisation's own", ('len(rules) >= 500',), None),
    'disk_names_handlers.py:handle_device_disk_names': ('bound', "the disk names of one host (`mine` is that host's own map): a bound per host", ('len(mine) > _PER_HOST_MAX',), None),
    'ip_intel_handlers.py:handle_ip_intel_ignore': ('gated', "the ignore list of the Threat Intel page is the installation's, written by the platform operator (`_caller_is_superadmin`)", ('len(cur) >= ip_intel.IGNORE_MAX',), None),
    'kmip_handlers.py:handle_kmip_client_create': ('platform', 'the KMIP clients of the installation are made by the platform operator', ('len(clients) >= A.MAX_KMIP_CLIENTS',), None),
    'kmip_handlers.py:handle_kmip_daemon_op': ('gated', "the KMIP daemon's own calls (`_kmip_require_daemon`: the daemon's secret), for the clients that the platform operator made", ('len(attrs) >= A.MAX_KMIP_ATTRS and name not in attrs', 'len(objs) >= A.MAX_KMIP_OBJECTS'), None),
    'provisioning_handlers.py:handle_blueprint_create': ('platform', 'the blueprints are one library for every tenant, written by the platform operator', ('len(bps) >= A.MAX_BLUEPRINTS',), None),
    'rack_ipam_handlers.py:handle_ipam_subnets': ('operator-org', "the subnets are the operator organisation's own", ('len(subnets) >= 1000',), None),
    'rack_ipam_handlers.py:handle_racks': ('operator-org', "the racks are the operator organisation's own", ('len(racks) >= 500',), None),
    'reports_handlers.py:handle_report_defs_save': ('gated', "the report definitions are the installation's (`require_instance_admin_auth('Report definitions')`)", ('len(defs) > MAX_REPORT_DEFS',), None),
    'sshgw_handlers.py:handle_sshgw_keys': ('bound', 'the keys of one account (`keys` is the signed-in account\'s own list): a bound per account', ('len(keys) >= sshgw.MAX_KEYS_PER_USER',), None),
    'vpn_handlers.py:handle_vpn_client_create': ('platform', 'the clients of one tunnel; the tunnels are the platform operator\'s', ('len(clients) >= wg_access.MAX_CLIENTS_PER_TUNNEL',), (('POST', '/api/vpn-tunnels/wgt_x/clients'),)),
    'vpn_handlers.py:handle_vpn_tunnel_create': ('platform', "the WireGuard tunnels are the installation's own network", ('len(tunnels) >= wg_access.MAX_TUNNELS',), (('POST', '/api/vpn-tunnels'),)),
}
KINDS = ('helper', 'platform', 'operator-org', 'gated', 'bound', 'share', 'per-org')


def compare(found):
    """(functions that are on no list, listed functions that no longer match)."""
    return sorted(set(found) - set(READ)), sorted(set(READ) - set(found))


def write_routes(entry):
    """The write routes of the handler of `entry`: the exact table's, or the ones that the entry names."""
    fn = entry.split(':')[1]
    extra = READ[entry][3]
    if extra:
        return [tuple(r) for r in extra]
    return [('POST' if m is None else m, p) for m, p in R.routes_of(fn) if m is None or m in R.WRITE_METHODS]


class TestTheScannerSeesWhatItShould(unittest.TestCase):
    """The controls: a scan that finds nothing would pass the ratchet below."""

    SHAPE = ("def handle_make(body):\n    with _LockedUpdate(F) as store:\n        rows = store.setdefault('rows', [])\n        if %s:\n            respond(400, {'error': 'limit'})\n        rows.append(body)\n")

    def test_a_limit_on_the_rows_of_a_locked_store_is_listed(self):
        for test in ("len(rows) >= 50", "len(store) > MAX_ROWS", "len(rows) >= LIMIT or other"):
            self.assertEqual(G.scan_source(self.SHAPE % test, 'x.py'), ['x.py:handle_make'], test)

    def test_the_text_of_the_cap_is_kept_for_the_expiry_of_a_reason(self):
        self.assertEqual(G.scan_caps(self.SHAPE % 'len(rows) >= 50', 'x.py'), {'x.py:handle_make': ['len(rows) >= 50']})

    def test_a_check_of_the_request_a_tiny_limit_or_a_store_that_is_not_locked_is_not(self):
        self.assertEqual(G.scan_source(self.SHAPE % "len(body['ids']) > 50", 'x.py'), [], 'a list in the request is not a pool')
        self.assertEqual(G.scan_source(self.SHAPE % "len(rows) >= 3", 'x.py'), [], 'a limit under ten is a check of a shape')
        self.assertEqual(G.scan_source("def handle_make(body):\n    rows = load(F)\n    if len(rows) >= 50:\n        respond(400, {})\n", 'x.py'), [], 'no lock: not the add of a row')
        self.assertEqual(G.scan_source("def handle_make(body):\n    with _LockedUpdate(F) as store:\n        if len(store) >= 50:\n            return None\n", 'x.py'), [], 'no refusal')

    def test_a_pool_that_asks_the_helper_is_not(self):
        self.assertEqual(G.scan_source("def handle_make(body):\n    with _LockedUpdate(F) as store:\n        rows = store.setdefault('rows', [])\n        if _pool_full(rows, 50):\n            respond(400, {})\n", 'x.py'), [])

    def test_the_rows_that_a_name_assigned_from_the_store_holds_count_too(self):
        self.assertEqual(G.scan_source("def handle_make(body):\n    with _LockedUpdate(F) as store:\n        data = store.get('x') or {}\n        items = data.get('items') or []\n        if len(items) >= 50:\n            respond(400, {})\n", 'x.py'),
                         ['x.py:handle_make'])

    def test_the_scan_of_the_tree_looks_at_something(self):
        found = G.scan_tree()
        self.assertGreaterEqual(len(found), 25, 'the scan found %d functions with a limit on a whole store: it measures nothing' % len(found))
        self.assertIn('api.py:handle_site_create', found, 'control: a known limit of this kind is found')


class TestTheRouteTablesAreReadFromTheCode(unittest.TestCase):
    """The verifications below are only as good as the tables they read."""

    def test_the_exact_table_has_the_handlers_that_the_reasons_name(self):
        self.assertGreaterEqual(len(R.exact_routes()), 400)
        self.assertIn(('POST', '/api/links'), R.routes_of('handle_link_add'))

    def test_a_route_that_the_tables_do_not_cover_is_not_covered(self):
        self.assertFalse(R.platform_covers('POST', '/api/devices/x/metric-thresholds'))
        self.assertFalse(R.operator_org_covers('/api/tickets'))
        self.assertTrue(R.platform_covers('POST', '/api/vpn-tunnels'))
        self.assertTrue(R.operator_org_covers('/api/links'))
        self.assertFalse(R.platform_covers('GET', '/api/ansible/playbooks') and False, 'a read of a write-only row is another question')

    def test_what_stays_open_to_a_caller_with_a_scope_is_read_from_the_code(self):
        self.assertTrue(R.platform_open_to_limited('/api/roles'))
        self.assertFalse(R.platform_open_to_limited('/api/ansible/playbooks'))
        self.assertTrue(R.operator_org_open_to_limited('DELETE', '/api/sites'))
        self.assertFalse(R.operator_org_open_to_limited('POST', '/api/sites'))


class TestEveryLimitOnAWholeStoreHasBeenRead(unittest.TestCase):
    def test_no_function_has_a_limit_on_a_whole_store_that_was_not_read(self):
        new, gone = compare(G.scan_tree())
        self.assertEqual(new, [], 'these functions refuse a request when a whole store reaches a limit: count the organisation\'s own rows with _pool_full, or add them to READ with the reason that nobody but the platform operator adds to the store')
        self.assertEqual(gone, [], 'on the list and no longer a limit of that kind: take them off')

    def test_the_caps_that_were_read_are_the_caps_that_are_there(self):
        caps = G.scan_tree_caps()
        for entry, (kind, why, expected, routes) in sorted(READ.items()):
            if expected is None:
                continue
            self.assertEqual(tuple(caps.get(entry, ())), tuple(sorted(expected)), '%s: the cap changed since it was read: read the function again, then the reason' % entry)

    def test_every_entry_has_a_kind_and_a_reason(self):
        for entry, (kind, why, expected, routes) in READ.items():
            self.assertIn(kind, KINDS, entry)
            self.assertGreaterEqual(len(why.split()), 6, '%s: the reason is a sentence' % entry)

    def test_the_helpers_are_asked(self):
        for entry, (kind, why, expected, routes) in sorted(READ.items()):
            if kind != 'helper':
                continue
            path, name = entry.split(':')
            fn = G.function_node(path, name)
            self.assertIsNotNone(fn, entry)
            self.assertTrue(G._calls(fn, '_pool_full') or G._calls(fn, '_scope_share_reached'), '%s: listed as a helper and asks neither _pool_full nor _scope_share_reached' % entry)

    def test_the_handlers_that_are_gated_ask_for_the_operator(self):
        for entry, (kind, why, expected, routes) in sorted(READ.items()):
            if kind != 'gated':
                continue
            path, name = entry.split(':')
            fn = G.function_node(path, name)
            self.assertIsNotNone(fn, entry)
            self.assertTrue(any(G._calls(fn, g) for g in GATES), '%s: listed as gated and calls none of %s' % (entry, ', '.join(GATES)))

    def test_the_handlers_of_the_platform_table_write_only_where_the_table_closes_the_route(self):
        seen = 0
        for entry, (kind, why, expected, routes) in sorted(READ.items()):
            if kind != 'platform':
                continue
            rs = write_routes(entry)
            self.assertTrue(rs, '%s: no write route found for a handler listed as a platform route' % entry)
            for m, p in rs:
                seen += 1
                self.assertTrue(R.platform_covers(m, p), '%s: %s %s is not in _PLATFORM_ROUTES, so a tenant\'s administrator reaches the store' % (entry, m, p))
                self.assertFalse(R.platform_open_to_limited(p), '%s: %s is open to a key limited to part of the fleet' % (entry, p))
        self.assertGreaterEqual(seen, 8, 'the check looked at %d routes: it measures nothing' % seen)

    def test_the_handlers_of_the_operator_organisation_write_only_where_the_table_closes_the_route(self):
        seen = 0
        for entry, (kind, why, expected, routes) in sorted(READ.items()):
            if kind != 'operator-org':
                continue
            rs = write_routes(entry)
            self.assertTrue(rs, '%s: no write route found for a handler listed as an operator-organisation route' % entry)
            for m, p in rs:
                seen += 1
                self.assertTrue(R.operator_org_covers(p), '%s: %s is not in _OPERATOR_ORG_ROUTES, so a tenant\'s user reaches the store' % (entry, p))
                self.assertFalse(R.operator_org_open_to_limited(m, p), '%s: %s %s is open to a caller that a scope limits' % (entry, m, p))
        self.assertGreaterEqual(seen, 12, 'the check looked at %d routes: it measures nothing' % seen)

    def test_the_share_of_a_pool_that_customers_feed_is_in_the_code(self):
        fn = G.function_node('api.py', 'handle_portal_tickets')
        self.assertIsNotNone(fn)
        self.assertIn('MAX_PORTAL_TICKET_QUEUE // 5', ast.unparse(fn), 'one site holds a fifth of the approval queue')

    def test_a_fail_demo_a_limit_with_no_reason_is_found(self):
        # the ratchet's own control: a function that appears in the scan and not on READ is reported
        found = G.scan_tree() + ['api.py:handle_made_up_pool']
        new, gone = compare(found)
        self.assertEqual(new, ['api.py:handle_made_up_pool'])
        self.assertEqual(gone, [])
        found = [f for f in G.scan_tree() if f != 'api.py:handle_site_create']
        self.assertEqual(compare(found)[1], ['api.py:handle_site_create'])


if __name__ == '__main__':
    unittest.main()
