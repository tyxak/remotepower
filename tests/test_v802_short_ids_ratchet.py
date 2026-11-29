#!/usr/bin/env python3
"""8.0.2 (the eighteenth read): an id that a request makes is not drawn from fewer than 64 bits and stored without asking whether it is taken, or the function says why not.

The id of an inbound token (32 bits) was drawn and stored; a tenant's administrator that drew the id of an operator's token disabled, re-pinned and deleted it, and one that drew the id of an agentless
host replaced the record (a tunnel and a compose stack were the same). They were found one at a time. `tests/short_ids.py` lists, from the code, the functions that make a value from fewer than 64 bits
(a literal under 8 bytes to `token_hex`, `token_urlsafe`, `token_bytes` or `os.urandom`, or `uuid4().hex[:k]` with k under 16) and do not call `_fresh_id`, which draws again while the id is in the store
that the caller holds under its lock. READ below holds the ones that were read, each with the reason that its id cannot be taken over; the test fails when:

  * a function appears that is on the list neither of the ones that ask nor of READ (ask, widen the id to 64 bits, or list it with the reason),
  * a listed function no longer matches (it asks now, or draws more bits, or was renamed or removed): take it off, so that the list only shrinks.

The functions that a tenant's administrator or a key limited to a group can drive and that make an id for a row of a store that the operator shares are pinned below to ask.
"""
import ast
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import short_ids as S  # noqa: E402

# functions that were read, with the reason that each needs no check of the id
READ = {
    'acme_handlers.py:_acme_queue_command': "an action id tags one command of one host, and the log it writes is under that host's own id (`_acme_log_path(dev_id, action_id)`)",
    'ai_provider.py:_send': 'the masking key of a WebSocket frame: not an id',
    'api.py:_auto_promote_incident_for_cluster': "made by the server from a cluster of alerts, into the operator's own incidents (the route that adds one by hand is refused to a tenant and to a limited key)",
    'api.py:_declarative_apply': "the operator's GitOps apply names the periods it declares (the route is the operator's own)",
    'api.py:_first_run_password_write': 'a suffix of a temporary file name beside the process id: not the id of a row (the eighteenth read)',
    'api.py:_generate_recovery_codes': 'ten one-time secrets of ONE account, not the ids of rows; the sign-in that takes them is rate limited',
    'api.py:_mailflow_step': 'a token inside one probe message, matched while that probe runs',
    'api.py:_mitigate_queue_command': 'an action id tags one command of one host, as the ACME one does',
    'api.py:_save_held': 'a suffix of a temporary file name beside the process id: not the id of a row (the eighteenth read)',
    'api.py:_te_store': "the ledger of time entries is the operator's own: a tenant's administrator and viewer are refused (the eighteenth read)",
    'api.py:handle_billing_config': "the module is off unless the operator turns it on, and the route is the operator's own: every other principal is refused (the eighteenth read)",
    'api.py:handle_cmd_library_add': "the add is the operator's own: a tenant's administrator and viewer are refused, and so is a key limited to a group (driven with an empty body, the eighteenth read), so a collision is between the operator's own rows",
    'api.py:handle_config_save': "the add is the operator's own: a tenant's administrator and viewer are refused, and so is a key limited to a group (driven with an empty body, the eighteenth read), so a collision is between the operator's own rows",
    'api.py:handle_contacts': "the add is the operator's own: a tenant's administrator and viewer are refused, and so is a key limited to a group (driven with an empty body, the eighteenth read), so a collision is between the operator's own rows",
    'api.py:handle_deadman_jobs': "the add is the operator's own: a tenant's administrator and viewer are refused, and so is a key limited to a group (driven with an empty body, the eighteenth read), so a collision is between the operator's own rows",
    'api.py:handle_incidents': "the add is the operator's own: a tenant's administrator and viewer are refused, and so is a key limited to a group (driven with an empty body, the eighteenth read), so a collision is between the operator's own rows",
    'api.py:handle_invoices': "the module is off unless the operator turns it on, and the route is the operator's own: every other principal is refused (the eighteenth read)",
    'api.py:handle_kb': "the module is off unless the operator turns it on, and the route is the operator's own: every other principal is refused (the eighteenth read)",
    'api.py:handle_link_add': "the add is the operator's own: a tenant's administrator and viewer are refused, and so is a key limited to a group (driven with an empty body, the eighteenth read), so a collision is between the operator's own rows",
    'api.py:handle_maintenance_list': 'a one-time repair of windows that were stored without an id, made under the lock of the list of windows: no route adds a window with it',
    'api.py:handle_monitoring_profiles': "the add is the operator's own: a tenant's administrator and viewer are refused, and so is a key limited to a group (driven with an empty body, the eighteenth read), so a collision is between the operator's own rows",
    'api.py:handle_quote_convert': "the module is off unless the operator turns it on, and the route is the operator's own: every other principal is refused (the eighteenth read)",
    'api.py:handle_quotes': "the module is off unless the operator turns it on, and the route is the operator's own: every other principal is refused (the eighteenth read)",
    'api.py:handle_reputation_add': "the add is the operator's own: a tenant's administrator and viewer are refused, and so is a key limited to a group (driven with an empty body, the eighteenth read), so a collision is between the operator's own rows",
    'api.py:handle_resolver_health_add': "the add is the operator's own: a tenant's administrator and viewer are refused, and so is a key limited to a group (driven with an empty body, the eighteenth read), so a collision is between the operator's own rows",
    'api.py:handle_service_baselines': "the add is the operator's own: a tenant's administrator and viewer are refused, and so is a key limited to a group (driven with an empty body, the eighteenth read), so a collision is between the operator's own rows",
    'api.py:save': 'a suffix of a temporary file name beside the process id: not the id of a row (the eighteenth read)',
    'attention_handlers.py:handle_na_suppress_add': "the add is the operator's own: a tenant's administrator and viewer are refused, and so is a key limited to a group (driven with an empty body, the eighteenth read), so a collision is between the operator's own rows",
    'autonomy_ops_handlers.py:_build_plan': "made by the server's own loop at the pace of its cooldowns, never at the pace of a caller (the eighteenth read), and a receipt is read by the organisation of its host",
    'business_services_handlers.py:handle_business_services': "the add is the operator's own: a tenant's administrator and viewer are refused, and so is a key limited to a group (driven with an empty body, the eighteenth read), so a collision is between the operator's own rows",
    'cmdb_handlers.py:handle_cmdb_doc_add': "the id is one of the rows of ONE host's own entry, and a row is found by the host and the id (the eighteenth read)",
    'cmdb_handlers.py:handle_cmdb_doc_update': "the id is one of the rows of ONE host's own entry, and a row is found by the host and the id (the eighteenth read)",
    'config_revisions_handlers.py:record_config_revision': "the operator's own history of its configuration: the saves that write it are the operator's, and a tenant's administrator is refused the restore",
    'dmarc_handlers.py:handle_dmarc_add': "the add is the operator's own: a tenant's administrator and viewer are refused, and so is a key limited to a group (driven with an empty body, the eighteenth read), so a collision is between the operator's own rows",
    'image_autoupdate_handlers.py:_apply_policy': "a receipt's id is shown, and the receipts are found by host, directory and fingerprint (IA.plan), never by id from a request",
    'kmip_handlers.py:handle_kmip_client_create': "the add is the operator's own: a tenant's administrator and viewer are refused, and so is a key limited to a group (driven with an empty body, the eighteenth read), so a collision is between the operator's own rows",
    'netappliance_handlers.py:_netconf_store_revision': "the id is one of the rows of ONE host's own entry, and a row is found by the host and the id (the eighteenth read)",
    'patch_plan_handlers.py:request_patch_preview': "the pending preview of ONE host, kept in that host's entry, one at a time",
    'remediation_handlers.py:_record_remediation_attempt': "made by the server's own loop at the pace of its cooldowns, never at the pace of a caller (the eighteenth read)",
    'reports_handlers.py:_archive_report': "a report that the operator's own schedule delivered and archives",
    'reports_handlers.py:_clean_report_def': "the add is the operator's own: a tenant's administrator and viewer are refused, and so is a key limited to a group (driven with an empty body, the eighteenth read), so a collision is between the operator's own rows",
    's3_client.py:check': 'the name of the test object that a connection check writes and removes',
    'snmp_device_handlers.py:_clean_trap_rule': "the add is the operator's own: a tenant's administrator and viewer are refused, and so is a key limited to a group (driven with an empty body, the eighteenth read), so a collision is between the operator's own rows",
    'tickets_handlers.py:handle_ticket_schedules': "the add is the operator's own: a tenant's administrator and viewer are refused, and so is a key limited to a group (driven with an empty body, the eighteenth read), so a collision is between the operator's own rows",
    'tls_ct_handlers.py:handle_tls_add': "the add is the operator's own: a tenant's administrator and viewer are refused, and so is a key limited to a group (driven with an empty body, the eighteenth read), so a collision is between the operator's own rows",
}

# functions that make an id for a row of a store that more than one organisation writes to, and ask
ASKS = [
    'api.py:handle_agentless_create', 'api.py:handle_tunnel_add', 'api.py:handle_automation_rule_create', 'api.py:handle_scripts_add', 'api.py:handle_schedule_add',
    'api.py:_create_portal_ticket', 'api.py:_run_automation_action', 'api.py:_create_confirmation', 'api.py:handle_inbound_webhooks_create', 'api.py:handle_portal_tickets',
    'tickets_handlers.py:handle_tickets', 'tickets_handlers.py:_create_scheduled_ticket', 'tickets_handlers.py:_fetch_ticket_replies', 'cve_handlers.py:handle_cve_campaigns',
    'apps_compose_handlers.py:handle_compose_stack_create', 'apps_compose_handlers.py:handle_app_catalog_deploy',
]
# and the ids that are made of 64 bits where a lookup in the store at every ingest would cost more than it buys
WIDE = ['api.py:_record_alert', 'api.py:handle_inbound_webhook']


def compare(found):
    """(functions that are on neither list, listed functions that no longer match)."""
    return sorted(set(found) - set(READ)), sorted(set(READ) - set(found))


def _calls_fresh_id(path, name):
    tree = ast.parse((S.CGI / path).read_text())
    for fn in ast.walk(tree):
        if isinstance(fn, ast.FunctionDef) and fn.name == name:
            return any(isinstance(n, ast.Call) and ast.unparse(n.func).split('.')[-1] == '_fresh_id' for n in ast.walk(fn))
    return None


class TestTheScannerSeesWhatItShould(unittest.TestCase):
    """The controls: a scan that finds nothing would pass the ratchet below."""

    def test_a_short_draw_with_no_question_about_it_is_listed(self):
        for src in ("def make():\n    return 'x_' + secrets.token_hex(6)\n", "def make():\n    return os.urandom(4).hex()\n", "def make():\n    return uuid.uuid4().hex[:12]\n",
                    "def make():\n    return A.secrets.token_urlsafe(5)\n"):
            self.assertEqual(S.scan_source(src, 'x.py'), ['x.py:make'], src)

    def test_a_draw_of_64_bits_or_more_is_not(self):
        for src in ("def make():\n    return secrets.token_hex(8)\n", "def make():\n    return os.urandom(16).hex()\n", "def make():\n    return uuid.uuid4().hex[:16]\n",
                    "def make():\n    return uuid.uuid4().hex\n", "def make(n):\n    return secrets.token_hex(n)\n"):
            self.assertEqual(S.scan_source(src, 'x.py'), [], src)

    def test_a_call_to_the_helper_clears_the_function(self):
        self.assertEqual(S.scan_source("def make(rows):\n    a = secrets.token_hex(4)\n    return _fresh_id('x_', 6, rows)\n", 'x.py'), [])
        self.assertEqual(S.scan_source("def make(rows):\n    return A._fresh_id('x_', 6, rows) or secrets.token_hex(6)\n", 'x.py'), [])

    def test_a_docstring_or_a_comment_that_names_the_helper_does_not(self):
        self.assertEqual(S.scan_source("def make():\n    \"\"\"asks _fresh_id\"\"\"\n    # _fresh_id\n    return secrets.token_hex(6)\n", 'x.py'), ['x.py:make'])

    def test_a_draw_belongs_to_the_function_that_holds_it(self):
        src = "def outer(rows):\n    def inner():\n        return secrets.token_hex(5)\n    return _fresh_id('x_', 6, rows)\n"
        self.assertEqual(S.scan_source(src, 'x.py'), ['x.py:inner'])

    def test_the_scan_of_the_tree_looks_at_something(self):
        sites = S.draw_sites()
        self.assertGreaterEqual(len(sites), 40, 'the scan found %d functions that draw fewer than 64 bits: it measures nothing' % len(sites))
        self.assertGreaterEqual(len(S.scan_tree()), 30)


class TestEveryShortDrawIsAskedAboutOrRead(unittest.TestCase):
    def test_no_function_is_on_neither_list(self):
        new, gone = compare(S.scan_tree())
        self.assertEqual(new, [], 'these functions draw an id of fewer than 64 bits and do not ask whether it is taken: call _fresh_id, draw 8 bytes or more, or list them in READ with the reason')
        self.assertEqual(gone, [], 'listed, and no longer found by the scan (they ask now, draw more bits, or are gone): take them off the list')

    def test_every_listed_function_has_a_reason(self):
        self.assertEqual([k for k, why in READ.items() if len(why.split()) < 4], [])

    def test_the_functions_that_a_tenant_or_a_limited_key_drives_ask(self):
        for spec in ASKS:
            path, name = spec.split(':')
            self.assertIs(_calls_fresh_id(path, name), True, '%s makes an id for a store that more than one organisation writes to, and does not ask whether it is taken' % spec)

    def test_the_alert_ids_are_64_bits(self):
        src = (S.CGI / 'api.py').read_text()
        self.assertEqual(src.count("'id':              'a-' + os.urandom(8).hex()"), 2)
        self.assertNotIn("'a-' + os.urandom(6)", src)


if __name__ == '__main__':
    unittest.main()
