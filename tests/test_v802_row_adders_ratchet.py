#!/usr/bin/env python3
"""8.0.2 (the seventeenth read): a route that adds a row to a store has a limit in front of it, or says why not.

The host store had none on the agentless route (300 hosts in two seconds against a cap of 20), the inbound webhook tokens and the manual blocks of Threat Intel had none (a tenant made 5,900 tokens, which every
intake request reads whole, and 1,500 blocks), and the PIN that enrols a machine had none (and one PIN could take the place of another). Each was found by reading; this holds the class.

`tests/row_adders.py` lists, from the code, the handlers that add a row to a store that they lock and show no bound in their own code (a length that is compared, a MAX_ constant, a limit helper, a cut after the add, a
rate limit, a refusal that says "limit reached"). READ below holds the ones that were read, each with the reason that it needs no limit; UNREAD holds the ones that have not been read. The test fails when:

  * a handler appears that is on neither list (put the limit in front of it, or list it in READ with the reason),
  * a listed handler no longer matches (it shows a bound now, or it was renamed or removed): take it off the list, so that the list only shrinks,
  * the UNREAD list grows (its ceiling is lowered in the commit that reads one).

A bound that a callee holds is not seen by the scan: such a handler is listed, read once, and moved to READ with the reason.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import row_adders as R  # noqa: E402

# handlers that were read, with the reason that each needs no limit
READ = {
    'ai_triage_handlers.py:handle_ai_incident_memory_clear': 'it takes rows away or empties a list: it adds none (the seventeenth read)',
    'api.py:handle_alert_mute_delete': 'it takes rows away or empties a list: it adds none (the seventeenth read)',
    'api.py:handle_custom_checks_delete': 'it takes rows away or empties a list: it adds none (the seventeenth read)',
    'api.py:handle_device_containers_clear': 'it takes rows away or empties a list: it adds none (the seventeenth read)',
    'api.py:handle_monitor_alerts_clear': 'it takes rows away or empties a list: it adds none (the seventeenth read)',
    'api.py:handle_push_unsubscribe': 'it takes rows away or empties a list: it adds none (the seventeenth read)',
    'api.py:handle_schedule_delete': 'it takes rows away or empties a list: it adds none (the seventeenth read)',
    'attention_handlers.py:handle_ignored_remove': 'it takes rows away or empties a list: it adds none (the seventeenth read)',
    'attention_handlers.py:handle_na_suppress_remove': 'it takes rows away or empties a list: it adds none (the seventeenth read)',
    'autonomy_ops_handlers.py:handle_autonomy_receipts_clear': 'it takes rows away or empties a list: it adds none (the seventeenth read)',
    'backups_handlers.py:handle_backup_job_delete': 'it takes rows away or empties a list: it adds none (the seventeenth read)',
    'ip_intel_handlers.py:handle_ip_intel_unblock': 'it takes rows away or empties a list: it adds none (the seventeenth read)',
    'sshgw_handlers.py:handle_sshgw_sessions_clear': 'it takes rows away or empties a list: it adds none (the seventeenth read)',
    'webterm_handlers.py:handle_webterm_auth': 'a signed ticket that expires: nothing is stored (the seventeenth read)',
    'acme_handlers.py:handle_acme_dns_credentials_set': "refused to a tenant's administrator, a tenant's viewer and a key limited to a group, driven with an empty body: the operator's own administrators are the only callers that reach it (the eighteenth read, b1_reach43)",
    'ai_triage_handlers.py:handle_log_sweep_run': 'one row for each host, replaced on every request; a deleted host takes it with it (host_purge.RULES, the eighteenth read)',
    'api.py:handle_ai_prompts_save': "refused to a tenant's administrator, a tenant's viewer and a key limited to a group, driven with an empty body: the operator's own administrators are the only callers that reach it (the eighteenth read, b1_reach43)",
    'api.py:handle_autopatch_update': 'it edits a policy that exists (its rings are cut to the allowed few by _autopatch_clean_rings) and adds none (the eighteenth read)',
    'api.py:handle_calendar_update': "refused to a tenant's administrator, a tenant's viewer and a key limited to a group, driven with an empty body: the operator's own administrators are the only callers that reach it (the eighteenth read, b1_reach43)",
    'api.py:handle_check_baselines_apply': "refused to a tenant's administrator, a tenant's viewer and a key limited to a group, driven with an empty body: the operator's own administrators are the only callers that reach it (the eighteenth read, b1_reach43)",
    'api.py:handle_cmd_library_update': "refused to a tenant's administrator, a tenant's viewer and a key limited to a group, driven with an empty body: the operator's own administrators are the only callers that reach it (the eighteenth read, b1_reach43)",
    'api.py:handle_dashboard_kinds_set': "refused to a tenant's administrator, a tenant's viewer and a key limited to a group, driven with an empty body: the operator's own administrators are the only callers that reach it (the eighteenth read, b1_reach43)",
    'api.py:handle_deadman_job': "refused to a tenant's administrator, a tenant's viewer and a key limited to a group, driven with an empty body: the operator's own administrators are the only callers that reach it (the eighteenth read, b1_reach43)",
    'api.py:handle_deadman_ping': 'it stamps the job that the token names (the last ping and a counter) and adds no row (the eighteenth read)',
    'api.py:handle_dependency_suggestions': 'a pair of hosts that the caller sees, in a list of strings that is read as a set; the rows of a deleted host go with it (host_purge.RULES, the eighteenth read)',
    'api.py:handle_device_decommission': 'it replaces a field of a row that is already there, or sets one document, and adds none (the eighteenth read)',
    'api.py:handle_device_live_start': 'one row for each host, replaced on every arming; a window that has run out is dropped at the next write and a deleted host takes its row with it (host_purge.RULES, the eighteenth read: the store was only ever added to, and every heartbeat read it)',
    'api.py:handle_device_monitored': 'it replaces a field of a row that is already there, or sets one document, and adds none (the eighteenth read)',
    'api.py:handle_device_poll_interval': 'it replaces a field of a row that is already there, or sets one document, and adds none (the eighteenth read)',
    'api.py:handle_drift_assign': "refused to a tenant's administrator, a tenant's viewer and a key limited to a group, driven with an empty body: the operator's own administrators are the only callers that reach it (the eighteenth read, b1_reach43)",
    'api.py:handle_drift_fetch_content': "it dedupes by command and by watched file, and the host is the caller's own (the eighteenth read)",
    'api.py:handle_gitops_set': "refused to a tenant's administrator, a tenant's viewer and a key limited to a group, driven with an empty body: the operator's own administrators are the only callers that reach it (the eighteenth read, b1_reach43)",
    'api.py:handle_lldp_suggestions': 'a pair of hosts that the caller sees, in a list of strings that is read as a set; the rows of a deleted host go with it (host_purge.RULES, the eighteenth read)',
    'api.py:handle_maintenance_run': "refused to a tenant's administrator, a tenant's viewer and a key limited to a group, driven with an empty body: the operator's own administrators are the only callers that reach it (the eighteenth read, b1_reach43)",
    'api.py:handle_monitor_pause': "refused to a tenant's administrator, a tenant's viewer and a key limited to a group, driven with an empty body: the operator's own administrators are the only callers that reach it (the eighteenth read, b1_reach43)",
    'api.py:handle_portal_session': "refused to a tenant's administrator, a tenant's viewer and a key limited to a group, driven with an empty body: the operator's own administrators are the only callers that reach it (the eighteenth read, b1_reach43)",
    'api.py:handle_quote_convert': 'one invoice for each accepted quote: the quote is stamped under the lock that reads it, so the second request is refused, and the module is off unless the operator turns it on (the eighteenth read)',
    'api.py:handle_role_update': 'it replaces a role that exists, and a key limited to a group is held to its scope (the eighteenth read)',
    'api.py:handle_signing_toggle': "refused to a tenant's administrator, a tenant's viewer and a key limited to a group, driven with an empty body: the operator's own administrators are the only callers that reach it (the eighteenth read, b1_reach43)",
    'api.py:handle_status_token': "refused to a tenant's administrator, a tenant's viewer and a key limited to a group, driven with an empty body: the operator's own administrators are the only callers that reach it (the eighteenth read, b1_reach43)",
    'api.py:handle_tasks_update': 'it edits four fields of a task that exists and adds none (the eighteenth read)',
    'api.py:handle_uninstall_agent': 'it replaces a field of a row that is already there, or sets one document, and adds none (the eighteenth read)',
    'api.py:handle_version_check': 'it caches the latest release in two config fields and adds no row (the eighteenth read)',
    'app_discovery_handlers.py:handle_device_app_dismiss': "refused to a tenant's administrator, a tenant's viewer and a key limited to a group, driven with an empty body: the operator's own administrators are the only callers that reach it (the eighteenth read, b1_reach43)",
    'attention_handlers.py:handle_ignored_add': "an entry stands for an item that was there: a key of the caller's own digest, a container that the host reports (at most 100 for a host) or a host that the caller sees (the eighteenth read)",
    'autonomy_ops_handlers.py:handle_autonomy_policy': 'one row for each organisation (keyed by the tenant); a key limited to a group is refused (the eighteenth read)',
    'backups_handlers.py:handle_proxmox_backup_threshold': "refused to a tenant's administrator, a tenant's viewer and a key limited to a group, driven with an empty body: the operator's own administrators are the only callers that reach it (the eighteenth read, b1_reach43)",
    'aihunt_handlers.py:handle_ai_hunt_ignore': "the platform operator's alone, and the ignore list is refused past 500 entries by aihunt.parse_ignore (IGNORE_MAX)",
    'aihunt_handlers.py:handle_ai_hunt_run': "the platform operator's alone, and it sets two fields of rows that are already there and adds none",
    'aihunt_handlers.py:handle_ai_hunt_settings': "the platform operator's alone, and it sets one document whose lists aihunt.clean_update bounds",
    'detections_handlers.py:handle_detections_rules_set':"the operator's own, and it sets the parameters of the rules of the catalog (an unknown rule is refused): the document cannot grow (the eighteenth read)",
    'dns_dashboard_handlers.py:handle_dns_vault_creds_set': "refused to a tenant's administrator, a tenant's viewer and a key limited to a group, driven with an empty body: the operator's own administrators are the only callers that reach it (the eighteenth read, b1_reach43)",
    'dns_dashboard_handlers.py:handle_dns_vault_import': "refused to a tenant's administrator, a tenant's viewer and a key limited to a group, driven with an empty body: the operator's own administrators are the only callers that reach it (the eighteenth read, b1_reach43)",
    'kmip_handlers.py:handle_kmip_daemon_state': "refused to a tenant's administrator, a tenant's viewer and a key limited to a group, driven with an empty body: the operator's own administrators are the only callers that reach it (the eighteenth read, b1_reach43)",
    'kmip_handlers.py:handle_kmip_install_snippet': "refused to a tenant's administrator, a tenant's viewer and a key limited to a group, driven with an empty body: the operator's own administrators are the only callers that reach it (the eighteenth read, b1_reach43)",
    'tickets_handlers.py:handle_ticket_autoreply': "refused to a tenant's administrator, a tenant's viewer and a key limited to a group, driven with an empty body: the operator's own administrators are the only callers that reach it (the eighteenth read, b1_reach43)",
    'tickets_handlers.py:handle_ticket_sla': "refused to a tenant's administrator, a tenant's viewer and a key limited to a group, driven with an empty body: the operator's own administrators are the only callers that reach it (the eighteenth read, b1_reach43)",
    'tls_ct_handlers.py:handle_tls_update': "refused to a tenant's administrator, a tenant's viewer and a key limited to a group, driven with an empty body: the operator's own administrators are the only callers that reach it (the eighteenth read, b1_reach43)",
    'vpn_handlers.py:handle_vpn_default_template': "refused to a tenant's administrator, a tenant's viewer and a key limited to a group, driven with an empty body: the operator's own administrators are the only callers that reach it (the eighteenth read, b1_reach43)",
    'webhook_log_handlers.py:handle_webhook_dlq_retry': "refused to a tenant's administrator, a tenant's viewer and a key limited to a group, driven with an empty body: the operator's own administrators are the only callers that reach it (the eighteenth read, b1_reach43)",
}

# handlers that have not been read yet (the list only shrinks)
UNREAD = []
UNREAD_CEILING = 0          # lower it, in the commit that reads one


def compare(found):
    """(handlers that are on neither list, listed handlers that no longer match)."""
    listed = set(READ) | set(UNREAD)
    found = set(found)
    return sorted(found - listed), sorted(listed - found)


class TestTheScannerSeesWhatItShould(unittest.TestCase):
    """The controls: a scan that finds nothing would pass the ratchet below."""

    ADD = (
        "def handle_make():\n"
        "{doc}"
        "    with _LockedUpdate(THINGS_FILE) as store:\n"
        "        store.setdefault('rows', []).append({{'id': 1}}){extra}\n"
    )

    def snippet(self, doc='', extra=''):
        return self.ADD.format(doc=('    """%s"""\n' % doc) if doc else '', extra=extra)

    def test_a_handler_that_adds_a_row_with_nothing_in_front_is_listed(self):
        self.assertEqual(R.scan_source(self.snippet(), 'x.py'), ['x.py:handle_make'])

    def test_a_docstring_that_says_limit_does_not_hide_it(self):
        self.assertEqual(R.scan_source(self.snippet(doc='Refuses past MAX_THINGS: limit reached, too many.'), 'x.py'), ['x.py:handle_make'])

    def test_a_comment_that_says_limit_does_not_hide_it(self):
        self.assertEqual(R.scan_source(self.snippet(extra='  # MAX_THINGS limit reached'), 'x.py'), ['x.py:handle_make'])

    def test_a_bound_in_the_code_clears_it(self):
        for extra in ("\n        if len(store['rows']) > MAX_THINGS: respond(400, {})", "\n        store['rows'] = store['rows'][-500:]", "\n        _org_count(store['rows'])"):
            self.assertEqual(R.scan_source(self.snippet(extra=extra), 'x.py'), [], extra)

    def test_a_handler_that_does_not_lock_a_store_or_add_nothing_is_not_listed(self):
        self.assertEqual(R.scan_source("def handle_read():\n    with _LockedUpdate(F) as store:\n        return store.get('rows')\n", 'x.py'), [])
        self.assertEqual(R.scan_source("def helper():\n    with _LockedUpdate(F) as store:\n        store.setdefault('rows', []).append(1)\n", 'x.py'), [])

    def test_the_scan_of_the_server_finds_what_it_found_when_the_list_was_made(self):
        found = R.scan_tree()
        self.assertGreaterEqual(len(found), 40, 'the scan of the server found %d handlers: it is measuring nothing' % len(found))


class TestTheListOfHandlersWithoutALimitOnlyShrinks(unittest.TestCase):
    def test_every_handler_that_adds_a_row_has_a_limit_in_front_of_it_or_has_been_read(self):
        new, stale = compare(R.scan_tree())
        self.assertEqual(new, [], 'a handler adds a row to a store that it locks and shows no bound. Put a limit in front of it (for each organisation: `_org_count`), or read what it adds and list it in READ '
                                  'with the reason: %s' % new)
        self.assertEqual(stale, [], 'listed, and no longer found by the scan (it shows a bound now, or it was renamed or removed): take it off the list so that the list only shrinks: %s' % stale)

    def test_the_unread_list_does_not_grow(self):
        self.assertLessEqual(len(UNREAD), UNREAD_CEILING, 'the list of handlers that have not been read grew: read one instead of listing another')
        self.assertEqual(len(UNREAD), len(set(UNREAD)), 'a handler is listed twice')

    def test_a_handler_is_read_or_unread_never_both_and_a_read_one_says_why(self):
        self.assertEqual(sorted(set(READ) & set(UNREAD)), [])
        for key, why in READ.items():
            self.assertTrue(isinstance(why, str) and len(why) > 15, '%s: say why it needs no limit' % key)


if __name__ == '__main__':
    unittest.main()
