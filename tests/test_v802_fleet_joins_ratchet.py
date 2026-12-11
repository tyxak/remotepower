#!/usr/bin/env python3
"""8.0.2 (the sixteenth read): a function that joins hosts of different organisations by a field that a tenant writes is read before it ships.

The readers of the fixes found one more such function every round (the dependency sweep, the exporter maps of the log and flow receivers, the never-block set, the sign-in list, the name lookup of an
alert token, the Threat Intel map of the Detections rule, the "managed" mark of network discovery, the VPN reach, the guess of a host's id from its name, and the registry credentials that a tenant's
image could borrow). The instances were fixed one by one; this holds the class.

`tests/fleet_joins.py` lists, from the code, the functions that read the whole fleet (or a store that agents write), iterate it, read a field that a tenant writes (address, host name, name, MAC) and name no
helper of the tenant layer. READ below holds the ones that have been read, each with the reason that it is safe; UNREAD holds the ones that have not been. The test fails when:

  * a function appears that is on neither list (read it: put the test of the organisation where it belongs, or list it in READ with the reason),
  * a listed function no longer matches (it names a tenant helper now, or it was renamed or removed): take it off the list, so that the list only shrinks,
  * the UNREAD list grows (its ceiling is lowered in the commit that reads one).

The scan looks at code only. A docstring or a comment that names `_device_tenant` is not a test of the organisation: the first version of this scan read text, and a docstring hid the function whose lookup
by name was the finding of this round.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fleet_joins as F  # noqa: E402

# functions that have been read, with the reason that each is safe
READ = {
    'aihunt_handlers.py:_hunt': "one host, found by its id; its name goes into that host's own alert",
    # a receiver: the host is the one that the token is pinned to, not one found by an address or a name that the sender writes
    'api.py:handle_heartbeat': 'keyed by the host whose token signed the request',
    'api.py:handle_snmp_trap_in': 'an SNMP trap token is pinned to one host',
    'api.py:handle_log_submit': 'keyed by the host whose token signed the request',
    'api.py:handle_packages_submit': 'keyed by the host whose token signed the request',
    'flow_handlers.py:_ingest_flow': 'keyed by the exporter host that the token is pinned to; the receiver maps a datagram to a host with exporter_hosts',
    'flow_handlers.py:handle_flow_in': 'as _ingest_flow: the exporter is the host that the token is pinned to',
    'flow_handlers.py:run_flow_export_check_if_due': 'per exporter host id; the alert carries the id of the host',
    # one organisation at a time, in a helper
    'flow_handlers.py:run_flow_dep_check_if_due': 'reads the conversations through _dep_observed_edges, which builds the index, the exporters and the peers one organisation at a time',
    'flow_handlers.py:_dependency_health': 'as run_flow_dep_check_if_due',
    # read on their own
    'traffic_handlers.py:traffic_widget': 'pure over `visible`, the caller\'s own hosts',
    'api.py:handle_custom_script_delete': 'takes a deleted script off `assigned_devices`; no host is found by a field that a tenant writes',
    'api.py:_compute_compliance': 'every caller passes the scoped host set; the daily sample is the fleet series, which _fleet_series_for_caller splits for each caller',
    'api.py:run_patch_sla_if_due': 'per host id; the events carry the id',
    'api.py:_check_resource_saturation': 'per host id; the events carry the id',
    'api.py:_image_update_view': 'the operator-level view and the plan; what a tenant reads (the container list of its host) goes through _registry_digest_for_caller, and the page gives a tenant no rows',
    'api.py:handle_device_containers': 'a per-host route (the router runs _enforce_device_scope first); the digest it shows goes through _registry_digest_for_caller',
    'api.py:_split_targets_by_os_support': 'keyed by host id: the callers resolve the targets, and the name that it reads is a label (R20)',
    'api.py:_queue_command_batch': 'keyed by host id: the callers resolve the targets, and the name that it reads is a label (R20)',
    'api.py:_queue_command_map': 'keyed by host id: the callers resolve the targets, and the name that it reads is a label (R20)',
    'api.py:_record_batch_job': 'keyed by host id: the callers resolve the targets, and the name that it reads is a label (R20)',
    'winapp_cve_handlers.py:windows_lists': 'keyed by host id (R20)',
    'api.py:_reeval_software_policy_all': 'keyed by host id (R20)',
    'api.py:_metrics_device_uptime': 'keyed by host id (R20)',
    'api.py:check_container_webhooks': 'keyed by host id (R20)',
    'problems_handlers.py:_failing_checks': 'filtered to the ids of the caller (R20)',
    'api.py:_fleet_health': 'an aggregate of the operator; a tenant is given _fleet_health_for_caller (R20)',
    'api.py:_build_posture_digest': 'an aggregate of the operator; a tenant is given the digest of its own hosts (R20)',
    'api.py:_rag_device_resolver': 'the index is read only through _rag_retrieve, which returns nothing for a tenant or a scoped caller (R20)',
    'api.py:_rag_fleet_rollups': 'the index is read only through _rag_retrieve, which returns nothing for a tenant or a scoped caller (R20)',
    'api.py:_build_runbook_snapshot': 'one host; the fleet context that goes with it is scoped with _scope_filter_devices (R20)',
    'api.py:_mcp_execute': 'by host id; both callers gate by host (R20)',
    'reports_handlers.py:_threats_section': 'every count is over the scoped ids (R20)',
    'rack_ipam_handlers.py:handle_rack': 'a tenant is refused (403) and a limited key reads only (R20)',
    'api.py:handle_device_compose_action': 'a per-host route: the router runs _enforce_device_scope first, and it reads by id (R20)',
    'api.py:handle_device_container_action': 'a per-host route: the router runs _enforce_device_scope first, and it reads by id (R20)',
    'api.py:handle_device_doc_draft': 'a per-host route: the router runs _enforce_device_scope first, and it reads by id (R20)',
    'api.py:handle_device_hardware': 'a per-host route: the router runs _enforce_device_scope first, and it reads by id (R20)',
    'api.py:handle_device_timeline': 'a per-host route: the router runs _enforce_device_scope first, and it reads by id (R20)',
    'api.py:handle_drift_fetch_content': 'a per-host route: the router runs _enforce_device_scope first, and it reads by id (R20)',
    'api.py:handle_services_device': 'a per-host route: the router runs _enforce_device_scope first, and it reads by id (R20)',
    'api.py:run_agentless_reachability_if_due': 'the targets go through _agentless_host and _tenant_probe_address (R20)',
    'snmp_device_handlers.py:run_snmp_if_history_if_due': 'the targets go through _device_snmp_target (R20)',
    'netappliance_handlers.py:run_netconfig_backup_if_due': 'the targets go through _routeros_target (R20)',
    'autonomy_ops_handlers.py:_blast_radius_for': 'a join by group and cmdb.function that no host record can satisfy today (no record carries cmdb): dead (R20)',
    'edge_blocklist_handlers.py:_sync': 'the edge list takes the evidence of the hosts that saw an address, an operator\'s host as well as a tenant\'s: the decided policy of the evidence ledger (listed under Known and unchanged in the review) (R20)',
}

# functions that have not been read yet (the list only shrinks)
UNREAD = [
]
UNREAD_CEILING = 0          # lower it, in the commit that reads one


def compare(found):
    """(functions that are on neither list, listed functions that no longer match)."""
    listed = set(READ) | set(UNREAD)
    found = set(found)
    return sorted(found - listed), sorted(listed - found)


class TestTheScannerSeesWhatItShould(unittest.TestCase):
    """The controls: a scan that finds nothing would pass the ratchet below, so it is shown to find what it is for, and to be blind to what it must be blind to."""

    JOIN = (
        "def by_host():\n"
        "{doc}"
        "    devices = load(DEVICES_FILE)\n"
        "    out = {{}}\n"
        "    for did, d in devices.items():\n"
        "        out[d.get('hostname')] = did{comment}\n"
        "{extra}"
        "    return out\n"
    )

    def snippet(self, doc='', comment='', extra=''):
        return self.JOIN.format(doc=('    """%s"""\n' % doc) if doc else '', comment=comment, extra=extra)

    def test_a_function_that_indexes_every_host_by_its_hostname_is_listed(self):
        self.assertEqual(F.scan_source(self.snippet(), 'x.py'), ['x.py:by_host'])

    def test_a_docstring_that_names_a_helper_does_not_hide_it(self):
        self.assertEqual(F.scan_source(self.snippet(doc='Uses _device_in_scope and _device_tenant, every tenant helper there is.'), 'x.py'), ['x.py:by_host'])

    def test_a_comment_that_names_a_helper_does_not_hide_it(self):
        self.assertEqual(F.scan_source(self.snippet(comment='    # a tenant and _device_tenant'), 'x.py'), ['x.py:by_host'])

    def test_a_test_of_the_organisation_in_the_code_clears_it(self):
        self.assertEqual(F.scan_source(self.snippet(extra="    out = {k: v for k, v in out.items() if _device_tenant(devices[v]) == 'default'}\n"), 'x.py'), [])
        self.assertEqual(F.scan_source(self.snippet(extra="    out = {k: v for k, v in out.items() if devices[v].get('tenant') == 'default'}\n"), 'x.py'), [])

    def test_a_store_that_holds_no_host_is_not_a_fleet(self):
        self.assertEqual(F.scan_source(self.snippet().replace('DEVICES_FILE', 'USERS_FILE'), 'x.py'), [])

    def test_a_read_that_does_not_use_a_field_that_a_tenant_writes_is_not_listed(self):
        src = "def count():\n    devices = load(DEVICES_FILE)\n    n = 0\n    for did, d in devices.items():\n        n += 1\n    return n\n"
        self.assertEqual(F.scan_source(src, 'x.py'), [])

    def test_the_scan_of_the_server_finds_what_it_found_when_the_list_was_made(self):
        found = F.scan_tree()
        self.assertGreaterEqual(len(found), 40, 'the scan of the server found %d functions: it is measuring nothing' % len(found))
        for known in ('api.py:handle_heartbeat', 'flow_handlers.py:_ingest_flow', 'api.py:_mcp_execute'):
            self.assertIn(known, found, 'a function that the scan found when the list was made is gone from it')


class TestTheListOfJoinsOnlyShrinks(unittest.TestCase):
    def test_every_function_that_joins_hosts_by_a_written_field_has_been_read(self):
        new, stale = compare(F.scan_tree())
        self.assertEqual(new, [], 'a function reads the fleet and keys it by a field that a tenant writes, and names no helper of the tenant layer. Read it: with several organisations a host of a tenant must '
                                  'not be found by, counted with or compared to a host of another by that text. Put the test of the organisation where it belongs, or list it in READ with the reason: %s' % new)
        self.assertEqual(stale, [], 'listed, and no longer found by the scan (it names a tenant helper now, or it was renamed or removed): take it off the list so that the list only shrinks: %s' % stale)

    def test_the_unread_list_does_not_grow(self):
        self.assertLessEqual(len(UNREAD), UNREAD_CEILING, 'the list of functions that have not been read grew: read one instead of listing another')
        self.assertEqual(len(UNREAD), len(set(UNREAD)), 'a function is listed twice')

    def test_a_function_is_read_or_unread_never_both_and_a_read_one_says_why(self):
        self.assertEqual(sorted(set(READ) & set(UNREAD)), [])
        for key, why in READ.items():
            self.assertTrue(isinstance(why, str) and len(why) > 15, '%s: say why it is safe' % key)


if __name__ == '__main__':
    unittest.main()
