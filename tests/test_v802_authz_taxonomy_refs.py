#!/usr/bin/env python3
"""8.0.2: the group operations of the taxonomy page tell a tenant what its own objects still name, and nothing of the operator's.

Renaming, merging or deleting a group rewrites the hosts that the caller sees and reports `orphan_references`: the stores that still name the old group (roles, auto-patch policies, rollouts, smart
groups, the settings). The count read the whole installation: driven as the administrator of a tenant, the answer said that the operator's roles and settings named the group of the same name ("store":
"roles", "references": 1). The numbers are small and the group name is the caller's own, and it still told a tenant that the operator keeps objects that name a group like theirs.

A tenant is told about the auto-patch policies and the rollouts that its own tenant made now (`tenant_gate`), and about no other store: the roles, the smart groups and the settings are the installation's.
The organisation that runs the installation, and an installation without tenancy, read all five as before.
"""
import os
import sys
import tempfile
import unittest

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-taxrefs-'))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import stores_support as S  # noqa: E402

setUpModule, tearDownModule = S.set_up_module, S.tear_down_module
api = S.api

SEL = {'type': 'group', 'value': 'prod'}


class _Base(S.Case):
    STORES = S.Case.STORES + ('ROLES_FILE', 'AUTOPATCH_FILE', 'ROLLOUTS_FILE', 'SMART_GROUPS_FILE')

    def setUp(self):
        super().setUp()
        self.set_cfg(tenancy_enforced=True, channel_filter={'group': 'prod'})      # a settings key that names the group (a notification filter keeps one as a plain `group`)
        api.save(api.TENANTS_FILE, {'acme': {'name': 'Acme', 'status': 'active', 'created': 1}})
        api.save(api.ROLES_FILE, {'roles': [{'name': 'ro-prod', 'permissions': [], 'scope': {'type': 'groups', 'values': ['prod']}}]})
        api.save(api.AUTOPATCH_FILE, {'policies': [{'id': 'op1', 'name': 'operator', 'target': SEL, 'tenant_gate': None},
                                                   {'id': 'ac1', 'name': 'acme', 'target': SEL, 'tenant_gate': 'acme'}]})
        api.save(api.ROLLOUTS_FILE, {'rollouts': [{'id': 'ro1', 'name': 'operator roll', 'rings': [{'selector': SEL}], 'tenant_gate': None},
                                                  {'id': 'ro2', 'name': 'acme roll', 'rings': [{'selector': SEL}], 'tenant_gate': 'acme'}]})
        self.seed_device('web1', group='prod')
        self.seed_device('acme1', group='prod', tenant='acme')
        self.add_user('tina', 'admin', 'Passw0rd!-tina', tenant_id='acme')
        self.tina = self.sign_in('tina', 'Passw0rd!-tina')

    def rename(self, token):
        return S.call('POST', '/api/taxonomy/groups/rename', {'from': 'prod', 'to': 'renamed'}, token=token)

    @staticmethod
    def refs(body):
        return {r['store']: r['references'] for r in (body or {}).get('orphan_references') or []}


class TestATenantIsToldAboutItsOwnObjectsOnly(_Base):
    def test_the_operator_reads_every_store_as_before(self):
        st, body = self.rename(self.admin)
        self.assertEqual(st, 200, body)
        self.assertEqual(self.refs(body), {'roles': 1, 'autopatch_policies': 2, 'rollouts': 2, 'config': 1}, 'control: the operator is told about the whole installation')

    def test_a_tenants_administrator_is_told_about_its_own_policy_and_rollout_and_nothing_else(self):
        st, body = self.rename(self.tina)
        self.assertEqual(st, 200, body)
        self.assertEqual(body['updated'], 1, 'only its own host is renamed')
        self.assertEqual(self.refs(body), {'autopatch_policies': 1, 'rollouts': 1})

    def test_the_operators_host_is_untouched(self):
        self.rename(self.tina)
        api._LOAD_CACHE.clear()
        self.assertEqual(api.load(api.DEVICES_FILE)['web1']['group'], 'prod')


class TestInstallationWithoutTenancyIsUnchanged(_Base):
    def test_every_store_is_counted(self):
        self.set_cfg(tenancy_enforced=False)
        st, body = self.rename(self.admin)
        self.assertEqual(st, 200, body)
        self.assertEqual(self.refs(body), {'roles': 1, 'autopatch_policies': 2, 'rollouts': 2, 'config': 1})


if __name__ == '__main__':
    unittest.main()
