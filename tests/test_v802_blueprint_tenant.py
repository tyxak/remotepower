#!/usr/bin/env python3
"""8.0.2: what a tenant's administrator can do with the operator's blueprints, found by the independent readers of the release and run again before it was fixed.

  * the render of a blueprint filled in the default of a secret variable for every administrator, a tenant's included, while the list of blueprints masks it for everyone. The render now
    leaves the variable unfilled (and lists it as missing) for a caller who belongs to a tenant, unless that caller supplies a value; the operator's own render, and every render with
    tenant isolation off, are unchanged;
  * found while reproducing it: POST /api/provisioning/blueprints/<id>/run (Terraform plan, apply and destroy on the server, with the operator's secret variables in the environment) was open to
    a tenant's administrator, because the platform table let the /run suffix through for the per-host checks of a playbook, and a blueprint has no host. It is the operator's now, in the
    table and in the handler.
The planted faults are in `<scratchpad>/spec_bp.py`.
"""
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-bptenant-'))
_TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(_TESTS))

from request_harness import RequestCase  # noqa: E402

SECRET = 'OPERATOR-SECRET-7f3a'
TENANTS = {'default': {'name': 'Default', 'status': 'active', 'created': 0, 'builtin': True},
           'acme': {'name': 'Acme', 'status': 'active', 'created': 0}, 'globex': {'name': 'Globex', 'status': 'active', 'created': 0}}
CLOUD_INIT = {'id': 'bp1', 'name': 'cloud', 'kind': 'cloud-init', 'folder': '', 'content': 'user=admin pw=${admin_pw} region=${region}', 'created': 1, 'updated': 1, 'created_by': 'admin',
              'variables': [{'name': 'admin_pw', 'label': 'password', 'default': SECRET, 'secret': True}, {'name': 'region', 'label': 'region', 'default': 'eu-1', 'secret': False}]}
TERRAFORM = {'id': 'tf1', 'name': 'infra', 'kind': 'terraform', 'folder': '', 'content': 'variable "AWS_KEY" {}', 'created': 1, 'updated': 1, 'created_by': 'admin',
             'variables': [{'name': 'AWS_KEY', 'label': 'key', 'default': SECRET, 'secret': True}]}


def setUpModule():
    import api_guard
    import env_guard

    api_guard.save(__name__)
    env_guard.save(__name__)


def tearDownModule():
    import api_guard
    import env_guard

    env_guard.restore(__name__)
    api_guard.restore(__name__)


class _Case(RequestCase):
    def setUp(self):
        super().setUp()
        self.api.save(self.api.TENANTS_FILE, TENANTS)
        self.api.save(self.api.PROVISION_FILE, {'blueprints': [dict(CLOUD_INIT), dict(TERRAFORM)]})
        self.settings(tenancy_enforced=True, iac_execute_enabled=True)
        # a Terraform that records every run and prints the secret it was given, so a run that should not have happened shows
        self.bin = tempfile.mkdtemp(prefix='rp-v802-fake-tf-')
        self.addCleanup(__import__('shutil').rmtree, self.bin, True)
        self.marker = Path(self.bin) / 'ran'
        script = Path(self.bin) / 'terraform'
        script.write_text('#!/bin/sh\necho "$1" >> "%s"\necho "key=$AWS_KEY"\n' % self.marker)
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
        old = os.environ['PATH']
        os.environ['PATH'] = self.bin + ':' + old
        self.addCleanup(os.environ.__setitem__, 'PATH', old)

    def settings(self, **cfg):
        self.put({}, **cfg)

    def render(self, token, bp='bp1', **body):
        return self.request('/api/provisioning/blueprints/%s/render' % bp, 'POST', token=token, body=body)

    def run_tf(self, token, op='plan'):
        return self.request('/api/provisioning/blueprints/tf1/run', 'POST', token=token, body={'op': op})

    def runs(self):
        return self.marker.read_text().split() if self.marker.exists() else []


class TestTheRenderKeepsTheOperatorsSecretDefault(_Case):
    def test_the_operator_gets_the_default_filled_in(self):
        st, out = self.render('k')
        self.assertEqual(st, 200, out)
        self.assertEqual(out['rendered'], 'user=admin pw=%s region=eu-1' % SECRET, "the control: it is the operator's library")
        self.assertEqual(out['missing'], [])

    def test_a_tenant_administrator_does_not(self):
        for who in ('ta', 'tb'):
            with self.subTest(who=who):
                st, out = self.render(who)
                self.assertEqual(st, 200, out)
                self.assertNotIn(SECRET, json.dumps(out), 'the answer does not hold the operator\'s secret anywhere')
                self.assertEqual(out['rendered'], 'user=admin pw=${admin_pw} region=eu-1', 'the variable is left as it is, and the others are filled in')
                self.assertEqual(out['missing'], ['admin_pw'])

    def test_a_tenant_administrator_can_give_a_value_of_their_own(self):
        st, out = self.render('ta', vars={'admin_pw': 'mine-1'})
        self.assertEqual(st, 200, out)
        self.assertEqual(out['rendered'], 'user=admin pw=mine-1 region=eu-1')
        self.assertEqual(out['missing'], [])

    def test_a_default_that_is_not_secret_is_for_everyone(self):
        st, out = self.render('ta')
        self.assertIn('region=eu-1', out['rendered'])

    def test_a_viewer_of_a_tenant_is_refused_as_before(self):
        st, out = self.render('tv')
        self.assertIn(st, (401, 403), out)
        self.assertNotIn(SECRET, json.dumps(out))

    def test_with_tenant_isolation_off_every_administrator_has_the_whole_library(self):
        self.settings(tenancy_enforced=False)
        st, out = self.render('ta')
        self.assertEqual(out['rendered'], 'user=admin pw=%s region=eu-1' % SECRET, 'one organisation: nothing to keep from an administrator')

    def test_a_flag_that_is_not_the_literal_true_is_not_a_secret_marker(self):
        """The marker is read as written: a default of a variable whose `secret` is anything but true is an ordinary one, as the list shows it."""
        bp = dict(CLOUD_INIT, variables=[{'name': 'admin_pw', 'label': 'p', 'default': 'plain-default', 'secret': False}, {'name': 'region', 'label': 'r', 'default': 'eu-1'}])
        self.api.save(self.api.PROVISION_FILE, {'blueprints': [bp]})
        self.api._LOAD_CACHE.clear()
        st, out = self.render('ta')
        self.assertEqual(out['rendered'], 'user=admin pw=plain-default region=eu-1')

    def test_the_list_masks_the_default_for_every_administrator(self):
        for who in ('k', 'ta'):
            st, out = self.request('/api/provisioning/blueprints', 'GET', token=who)
            self.assertEqual(st, 200, out)
            self.assertNotIn(SECRET, json.dumps(out), who)


class TestRunningTerraformOnTheServerIsTheOperators(_Case):
    def test_the_operator_runs_it(self):
        st, out = self.run_tf('k')
        self.assertEqual(st, 200, out)
        self.assertEqual(self.runs(), ['init', 'plan'])
        self.assertIn('key=' + SECRET, out['output'], 'the control: the operator\'s secret variable reaches its own run')

    def test_a_tenant_administrator_cannot_run_it_in_any_form(self):
        for who in ('ta', 'tb'):
            for op in ('plan', 'apply', 'destroy'):
                with self.subTest(who=who, op=op):
                    st, out = self.run_tf(who, op)
                    self.assertEqual(st, 403, out)
                    self.assertNotIn(SECRET, json.dumps(out))
        self.assertEqual(self.runs(), [], 'no Terraform process was started for any of them')

    def test_the_handler_refuses_a_tenant_administrator_by_itself(self):
        """The same answer when the dispatcher's table is not in front of it, so a change to the table cannot reopen the route."""
        st, out = self.call(self.api.handle_blueprint_run, 'tf1', method='POST', token='ta', body={'op': 'destroy'})
        self.assertEqual(st, 403, out)
        self.assertEqual(self.runs(), [])

    def test_the_table_lets_render_through_and_stops_run(self):
        api = self.api
        self.assertEqual(api._platform_route('/api/provisioning/blueprints/tf1/run', 'POST'), '/api/provisioning/blueprints')
        self.assertIsNone(api._platform_route('/api/provisioning/blueprints/bp1/render', 'POST'), 'a render fills a template for the caller\'s own hosts')
        self.assertIsNone(api._platform_route('/api/provisioning/blueprints', 'GET'), 'the list is read by every administrator')
        self.assertEqual(api._platform_route('/api/provisioning/blueprints', 'POST'), '/api/provisioning/blueprints')

    def test_with_tenant_isolation_off_the_run_is_unchanged(self):
        self.settings(tenancy_enforced=False, iac_execute_enabled=True)
        st, out = self.run_tf('ta')
        self.assertEqual(st, 200, out)
        self.assertEqual(self.runs(), ['init', 'plan'])


if __name__ == '__main__':
    unittest.main()
