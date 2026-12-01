#!/usr/bin/env python3
"""8.0.2: the families of write routes that an administrator key limited to part of the fleet can reach are a reviewed list, and a new one fails until someone has read it.

The rule "a key limited to part of the fleet is not the operator of the installation" was a list of what to refuse (`_PLATFORM_ROUTES`, `_OPERATOR_ORG_ROUTES`, `_require_platform_operator` in a
handler), and the independent read after the penetration test found the holes of a list: every write handler that asked for an administrator and named no scope was served to such a key. The
tables are now closed to it by default on the platform and the operator organisation's side (a write is refused unless the route is listed open); this is the ratchet for the rest.

It drives every write route that the route table has (565 at the time of writing), with an empty body, as an administrator key limited to one group, and groups the ones that were not refused
(401, 403, 404 and 405 are refusals) by the first two segments of the path. Each family below was read by its handler: what a handler does with that key is decided inside it (the host in the
path or the body is the key's own, the thing it makes is stamped with the key's scope, or the thing it changes is the caller's own), and the reason is the heading. A family that is not on the
list fails the test, so a new route cannot be served to such a key without someone looking at its handler; a family on the list that the key no longer reaches fails too, so the list only shrinks.
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

REVIEWED = {
    # the host is in the path or the body, and the gate before the handler (`_enforce_device_scope`, `_resolve_targets`, `_scope_block_device`) or the handler decides by the key's scope
    'a host of the key': '/api/devices /api/exec /api/reboot /api/shutdown /api/update-device /api/upgrade-device /api/uninstall /api/install /api/install-file /api/packages /api/scans '
                         '/api/scan-schedules /api/netscan-schedules /api/cve /api/secrets /api/secrets-scan /api/exposure /api/guard /api/scap /api/iac /api/pii /api/image-cves /api/compose '
                         '/api/host-config /api/ip-intel /api/acme /api/webterm /api/logs /api/ignored /api/command-queue /api/confirmations /api/alerts /api/alert-mutes /api/ansible '
                         '/api/checks /api/tasks /api/tickets /api/ai /api/autonomy /api/cmdb',
    # what it makes carries the scope of the key, or it refuses what reaches beyond it (the label rule, the scripts and rules, the keys and roles, the tokens and the credentials)
    # (8.0.2, the readers' round: `/api/custom-scripts` and `/api/patch-snapshots` came off this list when `_enforce_shared_definitions` closed them to a key with a scope, and the person's own
    # routes came off the next one when it closed them to every key; a smart group, a host profile and a role are changed by the operator only, and what the key makes of them is its own)
    'stamped or confined': '/api/scripts /api/automation /api/autopatch /api/maintenance /api/rollouts /api/enrollment-tokens /api/enroll /api/apikeys /api/roles /api/users '
                           '/api/snmp /api/inbound-webhooks /api/smart-groups /api/taxonomy /api/backup-jobs /api/scoped-credentials /api/config',
    # a definition, a suggestion or a query: it changes nothing on a host until a scope-checked action applies it, or it reads
    'a definition applied by a scoped action': '/api/device-profiles /api/monitoring-profiles /api/dependency-suggestions /api/lldp-suggestions /api/network-map /api/query',
    # the caller's own account, the browser's own beacons, and the AI brief of what the caller can see
    'the caller\'s own': '/api/auth /api/client-error /api/csp-report /api/debug-log /api/portal /api/security /api/time-entries',
}
FAMILIES = {f: why for why, fams in REVIEWED.items() for f in fams.split()}

_DRIVER = r'''
# The hosted runner has ansible-playbook and a laptop has not. Where it is there the route answers 404 for the playbook id the sweep made up, which this test reads as a refusal, and the
# family dropped off the list on the runner only. The sweep asks the same question everywhere when the program is taken away.
api._ansible_available = lambda: False
add_key('LIM', 'svc', scope={'type': 'groups', 'values': ['prod']})
WRITE = ('POST', 'PUT', 'PATCH', 'DELETE')
routes = []
for (m, p), fn in api._build_exact_routes().items():
    if m in WRITE or m is None:
        routes.append(((m or 'POST'), p))
for kind, methods, a, b, name, src in api._PATTERN_ROUTE_DEFS:
    if kind in ('eq', 'pat'):
        for m in (methods or ('POST',)):
            if m in WRITE:
                routes.append((m, a if kind == 'eq' else a + 'web1' + b))
rows, seen = [], set()
for m, p in routes:
    if (m, p) in seen:
        continue
    seen.add((m, p))
    if p.startswith('/api/tenants') or p.endswith('/logout') or p.startswith('/api/login'):
        continue
    r = call(m, p, 'LIM', {})
    rows.append([m, p, r[0]])
out['rows'] = rows
'''


def _family(path):
    return '/'.join(path.split('/')[:3])


class TestTheFamiliesAKeyLimitedToPartOfTheFleetReaches(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = real_stack.run(_DRIVER, timeout=1500)['rows']
        cls.reached = {}
        for m, p, st in cls.rows:
            if st not in (401, 403, 404, 405):
                cls.reached.setdefault(_family(p), []).append((m, p, st))

    def test_the_sweep_drove_the_route_table_and_found_the_key_refused_on_most_of_it(self):
        refused = sum(1 for _m, _p, st in self.rows if st in (401, 403, 404, 405))
        self.assertGreaterEqual(len(self.rows), 500, 'the control: the route table was driven (%d routes)' % len(self.rows))
        self.assertGreater(refused, len(self.rows) // 2, 'the control: the key is refused on most write routes (%d of %d)' % (refused, len(self.rows)))
        self.assertGreater(len(self.reached), 40, 'the control: the key reaches some families, which are what is listed (%d)' % len(self.reached))

    def test_every_family_the_key_reaches_has_been_read(self):
        new = {f: v[:3] for f, v in self.reached.items() if f not in FAMILIES}
        self.assertEqual(new, {}, 'a write route that a key limited to part of the fleet is served, in a family nobody has read. Read its handler: if the host or the thing it changes is the key\'s own, '
                                  'or what it makes carries the key\'s scope, add the family to REVIEWED with its reason; if it changes the installation or another scope, refuse it '
                                  '(`_refuse_instance_wide_for_limited_caller()` in the handler, or a row of `_PLATFORM_ROUTES` / `_OPERATOR_ORG_ROUTES`)')

    def test_a_family_on_the_list_that_the_key_no_longer_reaches_is_taken_off_it(self):
        gone = sorted(f for f in FAMILIES if f not in self.reached)
        self.assertEqual(gone, [], 'the list can only shrink: these families are refused to the key now')

    def test_the_families_that_the_penetration_read_closed_are_not_on_the_list(self):
        for closed in ('/api/na-suppress', '/api/proxmox', '/api/config/declarative', '/api/links', '/api/calendar', '/api/sites', '/api/contacts', '/api/incidents', '/api/integrations',
                       '/api/deadman', '/api/racks', '/api/ipam', '/api/oncall', '/api/wan', '/api/monitor', '/api/gitops', '/api/dmarc', '/api/tls', '/api/dns', '/api/virt'):
            self.assertNotIn(closed, FAMILIES, closed)
            self.assertNotIn(closed, self.reached, '%s was closed to a limited key and is served again: %s' % (closed, self.reached.get(closed)))


if __name__ == '__main__':
    unittest.main()
