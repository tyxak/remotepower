#!/usr/bin/env python3
"""8.0.2 (the nineteenth read): a limit that an organisation shares is asked by one helper, `_pool_full`, which asks for the organisation's own rows and for a caller's share of them.

The share of a key limited to part of the fleet was added to seven pools one at a time; nine more were found by the next reader (API keys, backup jobs, the two kinds of schedule, tasks, alert mutes,
tickets, smart groups, device profiles), and the share itself counted the rows of every organisation that carried an equal scope, so a tenant's key limited to a group called prod and the operator's key
limited to prod refused each other. `tests/pools.py` lists, from the code, each function that counts an organisation's rows with `_org_count` or `_org_count_new` itself. The test fails when:

  * such a function is not on ALLOWED (call `_pool_full`, or say why the count is not a limit on a caller),
  * a listed function no longer counts that way (take it off, so that the list only shrinks).

The pools that a caller with a scope can reach are pinned below to keep a stamp on the rows they make (`scope_gate`), because a pool whose rows carry none has no share to count.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pools as P  # noqa: E402

# functions that count an organisation's rows and are not a limit on a caller, each with the reason
ALLOWED = {
    'api.py:_autopatch_spawn_rollout': "the count that decides what to remove to make room for the rollout of a policy: it is the organisation's own, and nothing is refused because of it",
}

# creators that a caller with a scope can drive, and where the stamp (or the host) is
STAMPED = [
    ('api.py', 'handle_automation_rule_create'), ('api.py', 'handle_scripts_add'), ('api.py', 'handle_autopatch_create'), ('api.py', 'handle_schedule_add'),
    ('api.py', 'handle_inbound_webhooks_create'), ('api.py', 'handle_device_profiles'), ('api.py', 'handle_smart_groups'), ('api.py', 'handle_tunnel_add'),
    ('api.py', 'handle_netscan_schedules'), ('api.py', 'handle_scan_schedules_create'), ('api.py', 'handle_apikeys_create'), ('api.py', 'handle_tasks_add'),
    ('api.py', '_te_store'), ('tickets_handlers.py', 'handle_tickets'), ('backups_handlers.py', 'handle_backup_job_create'), ('cmdb_handlers.py', 'handle_scoped_credentials_add'),
    ('provisioning_handlers.py', 'handle_rollouts_create'),
    # the twentieth read: the two stores of mutes carry the stamp too (they were counted by the host that a row names, which took the operator's own rows of that host for the key's share)
    ('api.py', 'handle_alert_mutes'), ('api.py', 'handle_exposure_mute'),
]


def compare(found):
    """(functions that are on neither list, listed functions that no longer match)."""
    return sorted(set(found) - set(ALLOWED)), sorted(set(ALLOWED) - set(found))


class TestTheScannerSeesWhatItShould(unittest.TestCase):
    """The controls: a scan that finds nothing would pass the ratchet below."""

    def test_a_function_that_counts_the_organisations_rows_itself_is_listed(self):
        for call in ("_org_count(rows)", "A._org_count(rows)", "_org_count_new(rows, cand)", "A._org_count_new(rows, cand, owner_of=f)"):
            self.assertEqual(P.scan_source("def handle_make(rows, cand, f):\n    if %s >= 5:\n        return 1\n" % call, 'x.py'), ['x.py:handle_make'], call)

    def test_the_helper_itself_and_a_call_of_it_are_not(self):
        self.assertEqual(P.scan_source("def _pool_full(rows, limit):\n    return _org_count(rows) >= limit\n", 'x.py'), [])
        self.assertEqual(P.scan_source("def _org_count_new(rows, c):\n    return _org_count(rows)\n", 'x.py'), [])
        self.assertEqual(P.scan_source("def handle_make(rows):\n    if _pool_full(rows, 5):\n        return 1\n", 'x.py'), [])

    def test_a_name_in_a_docstring_or_a_comment_is_not_a_count(self):
        self.assertEqual(P.scan_source("def handle_make(rows):\n    \"\"\"counted with _org_count(rows)\"\"\"\n    # _org_count_new(rows, c)\n    return 1\n", 'x.py'), [])

    def test_a_count_belongs_to_the_function_that_holds_it(self):
        self.assertEqual(P.scan_source("def outer(rows):\n    def inner():\n        return _org_count(rows)\n    return _pool_full(rows, 5)\n", 'x.py'), ['x.py:inner'])

    def test_the_scan_of_the_tree_looks_at_something(self):
        sites = P.pool_sites()
        self.assertGreaterEqual(len(sites), 25, 'the scan found %d functions that call _pool_full: it measures nothing' % len(sites))
        self.assertGreaterEqual(len(P.scan_tree()), 1, 'control: the one count that is allowed is found')


class TestEveryLimitIsAskedByTheHelper(unittest.TestCase):
    def test_no_function_counts_the_rows_of_an_organisation_itself(self):
        new, gone = compare(P.scan_tree())
        self.assertEqual(new, [], 'these functions count an organisation\'s rows against a limit themselves, so a key limited to part of the fleet fills the pool: call _pool_full')
        self.assertEqual(gone, [], 'listed, and no longer counting that way: take them off the list')

    def test_every_listed_function_has_a_reason(self):
        self.assertEqual([k for k, why in ALLOWED.items() if len(why.split()) < 4], [])

    def test_the_pools_that_a_scoped_caller_reaches_keep_a_stamp_on_their_rows(self):
        for path, name in STAMPED:
            src = P.function_source(path, name)
            self.assertIsNotNone(src, '%s:%s is gone' % (path, name))
            self.assertTrue('_stamp_scope(' in src or '_caller_scope_stamp(' in src,
                            '%s:%s makes a row of a pool that a key limited to part of the fleet can reach and does not stamp it with the scope: the share has nothing to count' % (path, name))
            # the ledger of time entries (200,000 rows, the operator's own) keeps the cheap `len` for the whole store and asks only for the share
            self.assertTrue('_pool_full(' in src or '_scope_share_reached(' in src, '%s:%s does not ask the helper' % (path, name))

    def test_no_limit_is_counted_by_the_host_that_a_row_names(self):
        # the option is gone from the helpers: a share that takes another principal's rows of the same host for the caller's own was the twentieth read's finding
        for path in sorted((P.CGI).glob('*.py')):
            self.assertNotIn('by_host=True', path.read_text(), '%s counts a share by the host that a row names' % path.name)


if __name__ == '__main__':
    unittest.main()
