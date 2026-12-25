#!/usr/bin/env python3
"""8.0.2 (the twentieth read): a store that is cut to its newest rows is cut for each organisation, or it is a record that nothing reads back as a state.

`rows = rows[-N:]` over a store that several organisations write to drops the oldest rows of everybody when one of them adds a lot. The reader found three where the dropped rows were not history but
state: the ledger of parked changes (the operator's pending approval went out of it), the 2,000 acknowledged log lines (the line that the operator had cleared alerted again) and, found by this scan,
the ledger that the guards of an automation rule read (500 attempts: the attempts of a tenant's rule pushed the operator's rule's out, so the cooldown of a host and the cap on hosts per hour forgot them).

`tests/global_trims.py` lists, from the code, each function that locks a store and cuts it with a slice, `del rows[:k]` or by sorting and popping. This test fails when:

  * such a function is not on READ (cut it for each organisation with `_trim_per_org`, or say which kind of store it is),
  * a function on READ no longer cuts a store (so that the list only shrinks),
  * a reason names something that the function must contain (`_trim_per_org`, an archive) and it does not.

The kinds of reason:
  per-org     cut for each organisation (`_trim_per_org`, or the store's own per-organisation limit)
  per-key     a map of one list per host, per account or per tunnel: the cut is of one key's own list
  archived    what is cut is written to an archive first (the audit log, the fleet events, the command history)
  server      a ring that the server's own sweeps write, or an operator's setting: not fed by a tenant, a key or a customer
  history     a record of what happened that several organisations feed and that is read as history, not as a state: the oldest rows of everybody go first (Known and unchanged, with the advice in
              the review: where the record matters, read it from the audit log, which archives)
  text        the slice is of a string
  request     the slice is of a list that is built to be returned, or of the request's own list
"""
import ast
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import global_caps as G  # noqa: E402
import global_trims as T  # noqa: E402

KINDS = ('per-org', 'per-key', 'archived', 'server', 'history', 'text', 'request')

# 'file:function': (kind, reason, what the function must contain or None)
# Fixed in this batch, and so no longer on READ (the scan lists a function that cuts a store with a slice, and these do not): the ledger that the guards of an automation rule read and the receipts of the
# autonomy loop are cut for each organisation (`_trim_per_org`), and the two lists of muted secrets are refused at their limit and no longer cut after the answer was built.
CUT_PER_ORGANISATION = ('remediation_handlers.py:_record_remediation_attempt', 'autonomy_ops_handlers.py:_append_receipt', 'sshgw_handlers.py:handle_sshgw_audit')
REFUSED_AT_THE_LIMIT = ('api.py:handle_secrets_mute', 'api.py:handle_secrets_host_mute')

READ = {
    'aihunt_handlers.py:_act': ('server', "the addresses that the hunt itself banned at the edge, which only a host of the operator's organisation can cause when tenancy is on", 'DEFAULT_TENANT'),
    'aihunt_handlers.py:_hunt': ('per-key', 'the hashes of the lines already read from one host; the findings beside them are cut for each organisation', '_trim_per_org'),
    'aihunt_handlers.py:_into_attackers': ('server', "the attackers table is the installation's, one row for an address, cut oldest first as the Threat Intel sweep cuts it; a host adds only addresses that stand in its own log lines, as its sensor does", 'ATTACKER_CAP'),
    'ai_triage_handlers.py:_triage_tools': ('request', 'the first lines of the logs and the top findings that the tool returns', None),
    'ai_triage_handlers.py:capture_fix_outcome': ('history', 'the memory of what fixed which incident: read as precedent, not as a state', None),
    'ai_triage_handlers.py:handle_log_sweep_diagnose': ('text', 'the summary of a model answer is cut to a length', None),
    'ai_triage_handlers.py:run_incident_memory_if_due': ('history', 'the memory of what fixed which incident: read as precedent, not as a state', None),
    'api.py:_backfill_metrics': ('per-key', 'the metric window of one host', None),
    'api.py:_record_metrics': ('per-key', 'the metric window of one host', None),
    'api.py:_append_log_row': ('history', 'the rolling logs of deliveries and of suppressed alerts: a record of what happened, read as history; the oldest rows go first', None),
    'api.py:_dlq_record': ('history', "the dead letters of the operator's own channels: a storm of events shortens the list for everybody, and the log of deliveries is the record", None),
    'api.py:_enqueue_webhook_digest': ('history', "the held notifications of one destination of the operator's: a storm drops the oldest held lines, as it does with one organisation", None),
    'api.py:_ingest_drift_report': ('per-key', 'the drift history of one host', None),
    'api.py:_log_inbound': ('history', 'the log of the calls of the inbound webhooks: a record of what was called', None),
    'api.py:_maybe_mirror_drift_content': ('per-key', 'the captures of one watched path of one host', None),
    'api.py:_maybe_sample_compliance': ('server', 'a series that the server computes over the fleet', None),
    'api.py:_maybe_sample_health': ('per-key', 'the health series of one host, and the fleet series that the server computes', None),
    'api.py:_note_delivery': ('text', 'the key of a delivery is cut to a length', None),
    'api.py:_note_sign_in_source': ('per-org', 'the sign-in addresses of an organisation: its own limit (_SIGN_IN_SOURCES_MAX_TENANT), set in the fifteenth read', '_SIGN_IN_SOURCES_MAX_TENANT'),
    'api.py:_record_after_hours': ('history', 'a record of the events that happened out of hours: read as history', None),
    'api.py:_record_fleet_event': ('archived', 'the fleet events: the overflow is written to fleet_events_archive.jsonl.gz', 'archive'),
    'api.py:_record_self_alive': ('server', "the server's own hours of being alive", None),
    'api.py:_record_server_version_change': ('server', "the server's own versions", None),
    'api.py:_record_service_transition': ('per-key', 'the transitions of one unit of one host', None),
    'api.py:audit_log': ('archived', 'the audit log: the overflow is written to audit_log_archive.jsonl.gz', 'archive'),
    'api.py:enqueue_job': ('server', "the jobs that the report scheduler (the operator's) queues for retry", None),
    'api.py:handle_device_depends_on': ('per-key', 'the dependencies of one host (50)', None),
    'api.py:handle_device_live_sample': ('per-key', 'the live samples of one host', None),
    'api.py:_ingest_secret_findings': ('per-key', 'the fingerprints that one host has seen (2,000)', None),
    'guard_handlers.py:_queue_guard_action': ('text', 'the output of a check that is stored beside the host is cut to a length', None),
    'api.py:handle_iac_request': ('per-key', 'the pending requests of one host (8)', None),
    'api.py:handle_heartbeat': ('per-key', "the lists that a host's own heartbeat keeps for itself: the sudo log, the command output, the size history, the gateway history, the mailbox paths, the follow-ups", None),
    'api.py:handle_push_subscribe': ('per-key', 'the push subscriptions of one account (10)', None),
    'api.py:handle_snmp_trap_in': ('per-key', 'the traps of one host', None),
    'api.py:log_command': ('archived', 'the command history: the overflow is written to command_history_archive.jsonl.gz', 'archive'),
    'apps_compose_handlers.py:handle_compose_stack_action': ('text', 'the hash of a stack file is cut to a length', None),
    'business_services_handlers.py:run_business_services_if_due': ('server', "the history of the operator's own business services", None),
    'config_revisions_handlers.py:record_config_revision': ('server', "the revisions of the installation's settings (a platform route)", None),
    'edge_intel_handlers.py:run_edge_intel_if_due': ('text', 'the zones of one edge report and the sentence of its error are cut to a length', None),
    'fleet_ops_handlers.py:handle_devices_bulk_attrs': ('per-key', 'the tags of one host', None),
    'fleet_ops_handlers.py:handle_devices_bulk_tags': ('per-key', 'the tags of one host', None),
    'fleet_ops_handlers.py:handle_patch_approval_set': ('server', "the patch approvals are one list for the installation, written by whoever may write instance-wide policy", '_require_instance_wide_policy_writer'),
    'flow_handlers.py:_ingest_flow': ('per-key', 'the flow history of one host', None),
    'image_autoupdate_handlers.py:_apply_policy': ('server', "the receipts of the operator's own policy: its runs make at most max_hosts_per_run of them", None),
    'ip_intel_handlers.py:run_ip_intel_if_due': ('per-key', 'the report log of one address', None),
    'kmip_handlers.py:_kmip_log': ('server', "the operator's key manager's own log", None),
    'kmip_handlers.py:handle_kmip_daemon_op': ('request', 'the items of an answer to a client of the key manager are cut to what it asked for', None),
    'netappliance_handlers.py:_netconf_store_revision': ('per-key', 'the revisions of the configuration of one appliance', None),
    'news_watch_handlers.py:poll_once': ('server', "the items that the server's own poll of the security news keeps", None),
    'reports_handlers.py:_archive_report': ('server', "the archive of the reports that the operator's schedules deliver", None),
    'sshgw_handlers.py:_stamp_state': ('per-key', 'the state of one host: the last time its tunnel was seen', None),
    'vpn_handlers.py:run_vpn_stats_if_due': ('per-key', 'the samples of one tunnel', None),
}


# The helpers that cut a list that they are handed. The scan sees a cut only in a function that locks the store itself, and these have the lock of their caller, so they are found by their names
# (`_trim_*`, `_prune_*`, `_evict_*`, `_cap_*`) and read one by one. The alert ledger is the one that matters: it is one list of 5,000 for the installation, resolved alerts go first, and an open
# alert goes only when all 5,000 are open at once (a decision of the review, with its advice, under Known and unchanged).
HELPERS = {
    'api.py:_cap_log_buffer': ('per-key', 'the log lines of one host that are kept in the intake'),
    'api.py:_prune_backup_state': ('server', "the state of the operator's backup monitors, pruned to the monitors that exist"),
    'api.py:_prune_confirmations': ('per-org', 'the ledger of parked changes: cut for each organisation, and a scope holds a fifth of it'),
    'api.py:_prune_ignored_items': ('server', 'the ignores of hosts and containers that are gone'),
    'api.py:_prune_ignores_for_device': ('per-key', 'the ignores of one host'),
    'api.py:_prune_orphan_monitor_history': ('server', 'the history of monitors that no longer exist'),
    'api.py:_trim_alerts': ('history', 'the alert ledger (5,000 for the installation): resolved alerts go first, and an open one goes only when all 5,000 are open'),
    'api.py:_trim_password_histories': ('per-key', 'the old password hashes of one account'),
    'api.py:_trim_per_org': ('per-org', 'the helper itself: the newest rows of each organisation'),
    'api.py:_trim_sysinfo': ('request', "the telemetry of one host, cut to what the server keeps of it"),
    'cve_scanner.py:_trim_details': ('server', "the scanner's own cache of advisory details"),
    'edge_blocklist_handlers.py:_prune_bans': ('server', "the operator's bans, by their expiry"),
    'fleet_ops_handlers.py:_trim_unit_buffer': ('per-key', 'the lines of one unit of one host'),
    'ip_intel_handlers.py:_cap_hosts': ('request', 'the places named on a ledger, cut for the page that shows it'),
    'ip_intel_handlers.py:_trim_queue': ('per-key', 'the intake queue: the hosts are taken in turn (`_fair_order`), so one host that sends more does not push out the evidence of the others'),
    'thermal_sensors.py:_evict_stale': ('per-key', 'the hourly readings of one host'),
}


def compare(found):
    """(functions that are on no list, listed functions that no longer match)."""
    return sorted(set(found) - set(READ)), sorted(set(READ) - set(found))


class TestTheScannerSeesWhatItShould(unittest.TestCase):
    """The controls: a scan that finds nothing would pass the ratchet below."""

    HEAD = "def handle_make(body):\n    with _LockedUpdate(F) as store:\n        rows = store.setdefault('rows', [])\n        rows.append(body)\n        %s\n"

    def test_the_four_shapes_of_a_cut_are_listed(self):
        for cut in ("store['rows'] = rows[-500:]", "rows[:] = rows[-MAX:]", "del rows[:-MAX]", "for k in sorted(rows, key=lambda r: r['ts'])[:len(rows) - MAX]:\n            rows.pop(k)"):
            self.assertEqual(sorted(T.scan_trims(self.HEAD % cut, 'x.py')), ['x.py:handle_make'], cut)

    def test_a_map_rebuilt_from_the_newest_rows_of_a_sorted_copy_is_listed(self):
        cut = "store['rows'] = dict(sorted(rows.items(), key=lambda kv: kv[1])[-8:])"
        self.assertEqual(sorted(T.scan_trims(self.HEAD % cut, 'x.py')), ['x.py:handle_make'])

    def test_the_text_of_the_cut_is_kept(self):
        self.assertEqual(T.scan_trims(self.HEAD % "rows = rows[-500:]", 'x.py'), {'x.py:handle_make': ['rows = rows[-500:]']})

    def test_a_slice_of_a_list_that_is_not_the_store_a_tiny_cut_or_an_unlocked_function_is_not(self):
        self.assertEqual(T.scan_trims(self.HEAD % "other = body['ids'][:50]", 'x.py'), {}, 'a list of the request')
        self.assertEqual(T.scan_trims(self.HEAD % "first = rows[:3]", 'x.py'), {}, 'a cut under ten is a look at the first rows')
        self.assertEqual(T.scan_trims("def handle_make(rows):\n    rows = rows[-500:]\n", 'x.py'), {}, 'no lock: not a store')

    def test_the_scan_of_the_tree_looks_at_something(self):
        found = T.scan_tree_trims()
        self.assertGreaterEqual(len(found), 40, 'the scan found %d functions that cut a store: it measures nothing' % len(found))
        self.assertIn('api.py:audit_log', found, 'control: the audit log is cut to its newest rows')


class TestEveryCutOfAStoreHasBeenRead(unittest.TestCase):
    def test_no_function_cuts_a_store_that_was_not_read(self):
        new, gone = compare(T.scan_tree_trims())
        self.assertEqual(new, [], 'these functions cut a store that they lock: cut it for each organisation with _trim_per_org, or add it to READ with its kind')
        self.assertEqual(gone, [], 'on the list and no longer cutting a store: take them off')

    def test_every_helper_that_cuts_a_list_it_is_handed_has_been_read(self):
        found = T.scan_tree_helpers()
        self.assertGreaterEqual(len(found), 12, 'the scan found %d helpers: it measures nothing' % len(found))
        self.assertEqual(sorted(set(found) - set(HELPERS)), [], 'these functions cut a list that they are handed: add them to HELPERS with their kind (a store that several organisations feed is cut for each of them)')
        self.assertEqual(sorted(set(HELPERS) - set(found)), [], 'on the list and no longer there: take them off')
        for entry, (kind, why) in HELPERS.items():
            self.assertIn(kind, KINDS, entry)
            self.assertGreaterEqual(len(why.split()), 4, entry)

    def test_the_alert_ledger_is_the_one_history_helper_that_holds_open_rows(self):
        self.assertEqual(HELPERS['api.py:_trim_alerts'][0], 'history')
        text = ast.unparse(G.function_node('api.py', '_trim_alerts'))
        self.assertIn('resolved_at', text, 'the resolved alerts go first')

    def test_every_entry_has_a_kind_and_a_reason(self):
        for entry, (kind, why, needle) in READ.items():
            self.assertIn(kind, KINDS, entry)
            self.assertGreaterEqual(len(why.split()), 4, '%s: the reason is a sentence' % entry)

    def test_what_a_reason_names_is_in_the_function(self):
        checked = 0
        for entry, (kind, why, needle) in sorted(READ.items()):
            if needle is None:
                continue
            path, name = entry.split(':')
            fn = G.function_node(path, name)
            self.assertIsNotNone(fn, entry)
            text = ast.unparse(fn)
            self.assertIn(needle.lower() if kind == 'archived' else needle, text.lower() if kind == 'archived' else text, '%s: listed as %s and the function does not contain %s' % (entry, kind, needle))
            checked += 1
        self.assertGreaterEqual(checked, 5, 'the check looked at %d functions: it measures nothing' % checked)

    def test_the_stores_that_the_guards_and_the_waiting_receipts_are_read_from_are_cut_for_each_organisation(self):
        for entry in CUT_PER_ORGANISATION:
            self.assertNotIn(entry, READ, entry)
            fn = G.function_node(*entry.split(':'))
            self.assertTrue(G._calls(fn, '_trim_per_org'), '%s cuts its ledger as one list again' % entry)

    def test_the_lists_of_muted_secrets_are_refused_at_their_limit_and_not_cut_after_the_answer(self):
        for entry in REFUSED_AT_THE_LIMIT:
            self.assertNotIn(entry, READ, entry)
            text = ast.unparse(G.function_node(*entry.split(':')))
            self.assertIn("secret mute limit reached", text, entry)

    def test_the_cut_of_one_list_is_not_in_the_store_that_was_cut_per_organisation(self):
        # a fail demo of the scan itself: the old shape of the remediation ledger is found
        old = "def _record_remediation_attempt(att):\n    with A._LockedUpdate(A.REMEDIATIONS_FILE) as store:\n        attempts = store.setdefault('attempts', [])\n        attempts.append(att)\n        del attempts[:-_LEDGER_MAX]\n"
        self.assertEqual(sorted(T.scan_trims(old, 'remediation_handlers.py')), ['remediation_handlers.py:_record_remediation_attempt'])
        self.assertEqual(T.scan_trims(old.replace('del attempts[:-_LEDGER_MAX]', 'A._trim_per_org(attempts, _LEDGER_MAX)'), 'remediation_handlers.py'), {})


if __name__ == '__main__':
    unittest.main()
