#!/usr/bin/env python3
"""8.0.2 (the twenty-third read): the tables that a server process keeps in memory, one READ entry each (`tests/process_tables.py` lists them by syntax tree).

The store-level scans of this release (`global_caps`, `global_trims`) read what is kept in the data directory. A table in memory has the same shape of defect with a different cost: it is kept for as long as the
worker lives, and a table that is keyed by something that a caller names and that nothing prunes grows with every new name. The CSP report route takes no sign-in and kept a bucket for each address that ever
posted a report (`_csp_report_rate`): a prefix of 2^64 addresses fills a worker. It is bounded now, and the scan found no other table that a request can fill.

Kinds, and what each one says to the next reader:
  registry   filled when the modules are imported, and by nothing that a request does
  scalar     a counter or a stamp of this process (a list of one element, a dict of fixed keys)
  code keys  keyed by what the code names (a path of the data directory, a name of an environment variable, a place in the source)
  hosts      keyed by the id of a host that signed in with its token: one short string for each host that ever sent, and a host cannot send for another
  config     keyed by a row that an administrator saved (an issuer, a monitored target), so as many keys as rows
  bounded    the code removes from it or measures its length: it holds a limit of its own
A new table fails this test until it is read and given a kind and a reason: the list only grows by a decision, and an entry whose table is gone fails too (the list only shrinks by one).
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import process_tables  # noqa: E402

READ = {
    ('integrations.py', 'CONNECTORS'): ('registry', 'one entry for each connector, filled at import'),
    ('integrations.py', 'PLUGIN_CONNECTORS'): ('registry', 'the names of the connectors that a plugin brought, filled at import'),
    ('api.py', 'JOB_HANDLERS'): ('registry', 'the handlers of the job kinds, filled at import'),
    ('api.py', '_BROWSER_EXT_ANSWERS'): ('bounded', 'the answers of the fleet view of browser extensions for the last 30 seconds: 200 keys, the ones that have run out first'),
    ('api.py', '_CFG_DK_CACHE'): ('code keys', 'the key derived from the master key and the salt of the installation: one or two entries'),
    ('api.py', '_GEOIP_CACHE'): ('code keys', 'the two readers, country and asn'),
    ('api.py', '_METRIC_SEEDED'): ('bounded', 'the hosts whose metric state this process has read from the store: cleared at 20,000 ids, and a host that is let go is probed once more (8.0.2, the twenty-third read)'),
    ('api.py', '_OIDC_METADATA_CACHE'): ('config', 'the metadata of each issuer that is saved, for an hour; cleared when the single sign-on settings change'),
    ('api.py', '_OTLP_SPAN_BUFFER'): ('bounded', 'the spans of the trace exporter, flushed at its interval and cut at its own limit'),
    ('api.py', '_OTLP_SPAN_STATE'): ('scalar', 'the time of the last flush'),
    ('api.py', '_PERSONAL_SPENT'): ('config', 'the time that deliveries to an account\'s own destinations took, for each account and tenant that sent to one of late: dropped once it says nothing (8.0.5)'),
    ('api.py', '_PINNED_COUNTS'): ('bounded', 'the counts of the pinned queries of Home: at most MAX_HOME_QUERIES for a person, kept 30 seconds'),
    ('api.py', '_ROW_CACHE'): ('bounded', 'the stores that were read last, by the size of their text (RP_ROW_CACHE_MB), the ones read longest ago leave first'),
    ('api.py', '_ROW_CACHE_SAMPLE'): ('scalar', 'a counter of one element'),
    ('api.py', '_ROW_CACHE_STATS'): ('scalar', 'five counters that the row cache keeps for the page that reports it'),
    ('api.py', '_ROW_CACHE_TICK'): ('scalar', 'a counter of one element'),
    ('api.py', '_SECRET_CMD_CACHE'): ('code keys', 'the names of the two secrets that are fetched with a command (RP_CONFIG_KEY, RP_BACKUP_PASSPHRASE)'),
    ('api.py', '_csp_report_rate'): ('bounded', 'the route takes no sign-in: 2,000 buckets, the ones whose minute is over first, then the oldest half (8.0.2, the twenty-third read)'),
    ('api.py', '_last_rollout_tick'): ('scalar', 'a stamp of one element'),
    ('api.py', '_REFUSED_HELD'): ('code keys', 'the four kinds of report that a heartbeat can carry and the server refuses: the refusals that the line of the hour has not counted yet'),
    ('dns_dashboard_handlers.py', '_HARVEST_IGNORED_HELD'): ('scalar', 'a counter of one element: the harvests that were ignored since the line of the hour'),
    ('appliance_sensor_handlers.py', '_noted'): ('bounded', 'when each host was last written: from 2,000 keys the ones older than the interval go, which are due anyway (8.0.2, the twenty-third read)'),
    ('appliance_sensor_handlers.py', '_pending'): ('hosts', 'the day\'s counts of a host that have not been written; taken out when they are written'),
    ('ip_intel_handlers.py', '_REQLOG_PENDING'): ('bounded', 'the request samples that wait for the write; swapped out when it is made'),
    ('oncall_handlers.py', '_last_escalation_tick'): ('scalar', 'a stamp of one element'),
    ('tls_monitor.py', '_OPENSSL_PQ'): ('scalar', 'one element: the path of an openssl that can offer ML-KEM, found once per process (8.0.3)'),
    ('scheduler.py', '_LEADER'): ('scalar', 'which worker runs the scheduler'),
    ('snmp.py', '_V3_ENGINE_CACHE'): ('config', 'the engine of each SNMPv3 target (host, port, user) that a monitor names; dropped when it fails'),
    ('storage.py', '_CONNS'): ('code keys', 'one connection for each data directory'),
    ('storage.py', '_NETFS_CACHE'): ('code keys', 'one verdict for each path of the data directory'),
    ('storage_pg.py', '_SCHEMA_OK'): ('scalar', 'the process and the generation that the schema was checked for'),
    ('sweep_lanes.py', '_at_work'): ('self-removing', 'the thread at work for each sweep and tenant: the ended ones are taken out before one is added, so it holds those at work (8.0.5)'),
    ('sweep_lanes.py', '_queues'): ('self-removing', 'the sends waiting in each queue: its thread takes the key out when nothing is left, and each queue holds QUEUE_ALL_MAX at most (8.0.5)'),
    ('sweep_lanes.py', '_workers'): ('self-removing', 'the thread of each send queue: the ended ones are taken out before one is added (8.0.5)'),
    ('store_shapes.py', '_WARNED'): ('code keys', 'the places in the source that have warned once'),
    ('wsgi.py', '_DROPPED'): ('scalar', 'the time and the count of the last line about a body that was not read'),
}
# What an object keeps (`self.x = {}`), in the daemons and the handler modules: a module-level scan cannot see these, and a daemon has no module-level table at all.
READ_OBJECTS = {
    ('api.py', '_Spent.by'): ('config', 'the accounts whose delivery time counts against one budget: at most one row for each, taken out as the time comes back and emptied by a hold (8.0.5)'),
    ('sweep_lanes.py', '_Queue.turns'): ('self-removing', 'the accounts with sends waiting in one queue: an account leaves when its last send is taken; QUEUE_MAX each, QUEUE_ALL_MAX in all (8.0.5)'),
    ('flow/flow_parse.py', 'TemplateCache._t'): ('bounded', 'the templates of the exporters: 4,096, and the table is cleared when it is full (a hostile exporter cannot grow it)'),
    ('ip_intel_handlers.py', '_HostShares.hosts_in'): ('transient', 'the hosts that share an address, for one pass over the evidence; the object lives for one request'),
    ('push/remotepower-push.py', 'PushServer._last_nudge'): ('bounded', 'when each connected host was last nudged: taken out when its connection ends (8.0.2, the twenty-third read), so it holds the hosts that are connected'),
    ('push/remotepower-push.py', 'PushServer.connections'): ('bounded', 'the live connections, one for each host that signed in with its token; taken out when it ends'),
    ('rag_index.py', 'InfraIndex._device_tokens'): ('transient', 'the index of one corpus, rebuilt with it; the corpus is made of stores that are bounded'),
    ('rag_index.py', 'InfraIndex._doc_len'): ('transient', 'the index of one corpus, rebuilt with it'),
    ('rag_index.py', 'InfraIndex._postings'): ('transient', 'the index of one corpus, rebuilt with it'),
    ('rag_index.py', 'InfraIndex.emb_cache'): ('bounded', 'the vectors of the last corpus, cut when the corpus changes'),
    ('report_formats.py', '_Page.ops'): ('transient', 'the drawing operations of one page of one report'),
    ('sshgw/remotepower-sshgw.py', 'Gateway._audit_tasks'): ('self-removing', 'the audit writes in flight: each takes itself out when it is done (`add_done_callback(self._audit_tasks.discard)`)'),
    ('sshgw/remotepower-sshgw.py', 'Gateway._banned'): ('bounded', 'the addresses that are banned for a while: from 10,000 the bans that are over go, then the half that ends soonest (8.0.2, the twenty-third read; it was taken out only when the address came back)'),
    ('sshgw/remotepower-sshgw.py', 'Gateway._fails'): ('bounded', 'the failed sign-ins of each address in the last window (a defaultdict, which a read adds to): cleared at 10,000 addresses'),
    ('sshgw/remotepower-sshgw.py', 'Gateway._logging_in'): ('bounded', 'the sign-ins in progress for each address; taken out when each ends'),
    ('sshgw/remotepower-sshgw.py', 'Gateway.tunnels'): ('bounded', 'one tunnel for each host that is connected with its token; taken out when it closes'),
    ('sshgw/remotepower-sshgw.py', 'GatewaySSHServer._answers'): ('bounded', 'the answers that a sign-in waits for, held to a limit that the code measures'),
    ('sshgw/remotepower-sshgw.py', 'GatewaySession._early'): ('transient', 'the bytes of one session that arrive before its channel is confirmed, which asyncssh does as it accepts the open request; handed on and emptied when the channel is made'),
    ('sshgw/remotepower-sshgw.py', 'Tunnel.pending'): ('bounded', 'the requests of one tunnel that wait for an answer; taken out as each is answered'),
    ('sshgw/remotepower-sshgw.py', 'Tunnel.streams'): ('bounded', 'the streams of one tunnel, held to a limit that the code measures and taken out as each closes'),
    ('user_regex.py', '_Shape._firsts'): ('transient', 'the shape of one pattern that is being checked'),
    ('user_regex.py', '_Shape._sets'): ('transient', 'the shape of one pattern that is being checked'),
    ('user_regex.py', '_Shape.bodies'): ('transient', 'the shape of one pattern that is being checked'),
}

_KINDS = {'registry', 'scalar', 'code keys', 'hosts', 'config', 'bounded', 'transient', 'self-removing'}


class TestEveryTableOfAProcessIsRead(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = process_tables.scan()

    def test_the_population_is_not_empty_and_holds_the_table_that_this_round_found(self):
        self.assertGreaterEqual(len(self.rows), 25, 'the scan finds the tables of every module (29 when this was written)')
        csp = self.rows.get(('api.py', '_csp_report_rate'))
        self.assertIsNotNone(csp, 'the table of the CSP report route is the instance that this scan was written for')
        self.assertGreater(csp['len'], 0, 'it is measured now')
        self.assertGreater(csp['removes'], 0)

    def test_every_table_has_an_entry_and_every_entry_has_a_table(self):
        found, read = set(self.rows), set(READ)
        self.assertEqual(sorted(found - read), [], 'a table of a process that nobody has read: add an entry with its kind and its reason, or bound it (see the docstring)')
        self.assertEqual(sorted(read - found), [], 'an entry whose table is gone, or no longer grows: remove the entry')

    def test_every_entry_has_a_kind_and_a_reason(self):
        for key, (kind, reason) in READ.items():
            self.assertIn(kind, _KINDS, key)
            self.assertGreater(len(reason), 20, key)

    def test_a_table_that_is_called_bounded_removes_from_itself_or_measures_its_length(self):
        for key, (kind, _reason) in READ.items():
            if kind == 'bounded':
                row = self.rows[key]
                self.assertTrue(row['removes'] or row['len'], '%s %s says it is bounded and the code neither removes from it nor measures it' % key)

    def test_a_table_that_a_host_or_a_saved_row_keys_has_a_removal_or_a_length_test(self):
        # `hosts` and `config` are the two kinds whose keys come from outside the code (a host that signs in, a row that an administrator saved). Such a table that nothing removes from and nothing measures grows
        # with every new id: a host that is enrolled and deleted over and over leaves one key each time. None is left (the one that was, `_METRIC_SEEDED`, is cleared at 20,000 ids).
        risky = sorted(k for k, (kind, _r) in READ.items() if kind in ('hosts', 'config') and not (self.rows[k]['removes'] or self.rows[k]['len']))
        self.assertEqual(risky, [], 'a table keyed by a host id or a saved row that nothing prunes: bound it, or give it a kind that says why it cannot grow')


class TestEveryTableThatAnObjectKeepsIsRead(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = process_tables.scan_objects()

    def test_the_population_is_not_empty_and_holds_the_daemons(self):
        self.assertGreaterEqual(len(self.rows), 15, 'the scan finds the tables that objects keep (20 when this was written)')
        self.assertIn(('push/remotepower-push.py', 'PushServer._last_nudge'), self.rows, 'the table of the push daemon that this scan found is the control')
        self.assertIn(('flow/flow_parse.py', 'TemplateCache._t'), self.rows, 'the template cache of the flow collector is the table that a hostile exporter would fill')

    def test_every_table_has_an_entry_and_every_entry_has_a_table(self):
        found, read = set(self.rows), set(READ_OBJECTS)
        self.assertEqual(sorted(found - read), [], 'a table that an object keeps and nobody has read: add an entry with its kind and its reason, or bound it')
        self.assertEqual(sorted(read - found), [], 'an entry whose table is gone, or no longer grows: remove the entry')

    def test_every_entry_has_a_kind_and_a_reason(self):
        for key, (kind, reason) in READ_OBJECTS.items():
            self.assertIn(kind, _KINDS, key)
            self.assertGreater(len(reason), 20, key)

    def test_a_table_that_is_called_bounded_removes_from_itself_or_measures_its_length(self):
        for key, (kind, _reason) in READ_OBJECTS.items():
            if kind == 'bounded':
                row = self.rows[key]
                self.assertTrue(row['removes'] or row['len'], '%s %s says it is bounded and the code neither removes from it nor measures it' % key)

    def test_a_defaultdict_that_is_only_read_still_grows(self):
        src = "import collections\nclass C:\n    def __init__(self):\n        self.fails = collections.defaultdict(list)\n\n    def note(self, ip):\n        return self.fails[ip]\n"
        self.assertEqual(process_tables.scan_objects({'x.py': src})[('x.py', 'C.fails')]['adds'], 1, 'a read of a defaultdict creates the key')
        mod = "import collections\n_seen = collections.defaultdict(list)\n\ndef note(ip):\n    return _seen[ip]\n"
        self.assertEqual(process_tables.scan({'x.py': mod})[('x.py', '_seen')]['adds'], 1)

    def test_the_scan_sees_a_table_that_an_object_fills_and_nothing_prunes(self):
        src = "class C:\n    def __init__(self):\n        self.seen = {}\n\n    def note(self, ip):\n        self.seen[ip] = 1\n"
        rows = process_tables.scan_objects({'x.py': src})
        self.assertEqual(rows[('x.py', 'C.seen')]['adds'], 1)
        self.assertEqual((rows[('x.py', 'C.seen')]['removes'], rows[('x.py', 'C.seen')]['len']), (0, 0))
        pruned = src + "\n    def forget(self, ip):\n        self.seen.pop(ip, None)\n"
        self.assertEqual(process_tables.scan_objects({'x.py': pruned})[('x.py', 'C.seen')]['removes'], 1)
        rebuilt = src + "\n    def reset(self):\n        self.seen = {}\n"
        self.assertEqual(process_tables.scan_objects({'x.py': rebuilt})[('x.py', 'C.seen')]['removes'], 1, 'a second assignment of the attribute empties it')


class TestTheScanSeesTheClass(unittest.TestCase):
    def test_a_table_that_a_function_fills_and_nothing_prunes_is_found(self):
        src = "_seen = {}\n\ndef note(ip):\n    _seen[ip] = 1\n"
        rows = process_tables.scan({'x.py': src})
        self.assertEqual(rows[('x.py', '_seen')]['adds'], 1)
        self.assertEqual((rows[('x.py', '_seen')]['removes'], rows[('x.py', '_seen')]['len']), (0, 0))

    def test_a_store_through_an_attribute_and_a_removal_through_another_module_are_seen(self):
        a = "_cache = {}\n"
        b = "def put(A, k):\n    A._cache[k] = 1\n    if len(A._cache) > 3:\n        A._cache.pop(k, None)\n"
        rows = process_tables.scan({'a.py': a, 'b.py': b})
        self.assertEqual((rows[('a.py', '_cache')]['adds'], rows[('a.py', '_cache')]['removes'], rows[('a.py', '_cache')]['len']), (1, 1, 1))

    def test_a_table_that_nothing_adds_to_and_a_bounded_deque_are_not_tables_of_this_kind(self):
        src = "from collections import deque\n_a = {}\n_ring = deque(maxlen=5)\n\ndef f():\n    _ring.append(1)\n    return _a.get(1)\n"
        self.assertEqual(process_tables.scan({'x.py': src}), {})


if __name__ == '__main__':
    unittest.main()
