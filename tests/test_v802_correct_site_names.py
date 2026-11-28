#!/usr/bin/env python3
"""8.0.2: a site typed into a box is the site the person means, whether they type its name or its id.

A site has a random id, and a host carries that id. No page shows the id: the Sites page lists the name and the slug. Twelve boxes take a site as text, and each compared what was typed with the
ids. The bulk Edit attributes box answered "unknown site" for a name, an auto-placement rule gave a new host the typed text as its site, and a role, a maintenance window, an auto-patch policy,
a rollout ring, a notification scope, a VPN tunnel's reach, a scoped credential, a smart group and an API key's scope that were given a name matched no host, with no word to say so (a
maintenance window that covers no host holds nothing, a role that admits no host is a locked-out operator, and the scope of an API key is a boundary).

`_resolve_site` takes an id or a name (or a slug) and returns the id, and every save asks it, stores the id and refuses a value that is neither.

  * the helper: id, name, slug, case, spaces, a name that two sites share, an empty value, a value of the wrong kind;
  * each save, driven through its route: the name typed is stored as the id, the host of that site is matched, a value that names no site is refused and nothing is stored;
  * the census, by syntax tree: every function that sets a host's site against another value is listed with where that value came from, so a new one has to be classified.
"""
import ast
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-sites-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CGI = ROOT / 'server' / 'cgi-bin'

LONDON = 'Qx7LmN2aBcD'
OSLO = 'Zr4TpK9wEfG'
SITES = {
    LONDON: {'name': 'London DC', 'slug': 'london-dc', 'created': 1, 'created_by': 'admin'},
    OSLO: {'name': 'Oslo', 'slug': 'oslo', 'created': 1, 'created_by': 'admin'},
}


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


def _hosts():
    now = int(time.time())
    return {
        'd1': {'id': 'd1', 'name': 'web01', 'hostname': 'web01', 'os': 'Debian 12', 'last_seen': now, 'site': LONDON, 'ip': '192.0.2.11'},
        'd2': {'id': 'd2', 'name': 'db01', 'hostname': 'db01', 'os': 'Debian 12', 'last_seen': now, 'site': OSLO, 'ip': '192.0.2.12'},
        'd3': {'id': 'd3', 'name': 'app01', 'hostname': 'app01', 'os': 'Debian 12', 'last_seen': now, 'site': '', 'ip': '192.0.2.13'},
    }


class _Sites(RequestCase):
    def setUp(self):
        super().setUp()
        self.api.save(self.api.SITES_FILE, SITES)
        self.put(devices=_hosts())

    def stored(self, path):
        self.api._LOAD_CACHE.clear()
        return self.api.load(path)

    def refused(self, status_body):
        status, body = status_body
        self.assertEqual(status, 400, body)
        self.assertEqual(body.get('error'), self.api._SITE_VALUES_UNKNOWN)
        return body


class TestTheHelper(_Sites):

    def test_an_id_is_itself(self):
        self.assertEqual(self.api._resolve_site(LONDON), LONDON)

    def test_a_name_is_its_id_in_any_case_and_with_spaces_around_it(self):
        for typed in ('London DC', 'london dc', 'LONDON DC', '  London DC  ', 'London   DC'):
            with self.subTest(typed=typed):
                self.assertEqual(self.api._resolve_site(typed), LONDON)

    def test_a_slug_is_its_id(self):
        self.assertEqual(self.api._resolve_site('london-dc'), LONDON)

    def test_an_empty_value_is_no_site_and_a_stranger_is_none(self):
        self.assertEqual(self.api._resolve_site(''), '')
        self.assertEqual(self.api._resolve_site('   '), '')
        self.assertEqual(self.api._resolve_site(None), '')
        self.assertIsNone(self.api._resolve_site('Paris'))
        self.assertIsNone(self.api._resolve_site('London'), 'a part of a name is not the name')

    def test_a_value_of_the_wrong_kind_does_not_raise(self):
        for odd in (5, 1.5, ['London DC'], {'a': 1}, True):
            with self.subTest(odd=odd):
                self.api._resolve_site(odd)

    def test_the_name_wins_over_a_slug_and_a_shared_name_is_not_guessed(self):
        sites = dict(SITES)
        sites['aaaaaaaaaaa'] = {'name': 'hq-1', 'slug': 'hq-1'}
        sites['bbbbbbbbbbb'] = {'name': 'HQ 1', 'slug': 'hq-1'}      # the slug of this one is the name of the other
        self.assertEqual(self.api._resolve_site('hq-1', sites), 'aaaaaaaaaaa', 'a name beats a slug')
        sites['ccccccccccc'] = {'name': 'hq-1', 'slug': 'other'}      # two sites with one name
        self.assertIsNone(self.api._resolve_site('hq-1', sites), 'two sites share the name: refused, not guessed')

    def test_a_list_keeps_the_order_once_each_and_reports_what_it_could_not_place(self):
        ids, unknown = self.api._resolve_sites(['Oslo', LONDON, 'oslo', '', 'Paris', 'london dc'])
        self.assertEqual(ids, [OSLO, LONDON])
        self.assertEqual(unknown, ['Paris'])

    def test_the_two_that_answer_a_request_refuse_with_the_sentence_the_pages_translate(self):
        for fn, arg in ((self.api._site_id_or_400, 'Paris'), (self.api._site_id_or_400, ''), (self.api._site_ids_or_400, ['Paris']), (self.api._site_ids_or_400, [])):
            with self.subTest(fn=fn.__name__, arg=arg):
                with self.assertRaises(self.api.HTTPError) as cm:
                    fn(arg)
                self.assertEqual(cm.exception.status, 400)
        self.assertEqual(self.api._site_id_or_400('london dc'), LONDON)
        self.assertEqual(self.api._site_ids_or_400(['london dc', 'Oslo']), [LONDON, OSLO])


class TestTheRegistryItself(_Sites):
    """The names have to be unique for a name to name one site, and the dialog has to keep what it sends."""

    def test_a_new_site_keeps_the_note_the_dialog_sends(self):
        status, body = self.request('/api/sites', 'POST', body={'name': 'Paris', 'note': 'second line, rack 4', 'lat': '48.85', 'lng': '2.35'})
        self.assertEqual(status, 200, body)
        site = self.stored(self.api.SITES_FILE)[body['id']]
        self.assertEqual(site['note'], 'second line, rack 4')
        self.assertEqual((site['lat'], site['lng']), (48.85, 2.35))
        status, body = self.request('/api/sites', 'POST', body={'name': 'Rome'})
        self.assertEqual(status, 200, body)
        self.assertNotIn('note', self.stored(self.api.SITES_FILE)[body['id']], 'no note typed, none stored')

    def test_a_rename_to_the_name_of_another_site_is_refused(self):
        status, body = self.request('/api/sites/' + OSLO, 'PUT', body={'name': 'london dc'})
        self.assertEqual(status, 409, body)
        self.assertEqual(self.stored(self.api.SITES_FILE)[OSLO]['name'], 'Oslo')

    def test_a_site_can_be_renamed_to_its_own_name_in_another_case_and_to_a_free_name(self):
        status, body = self.request('/api/sites/' + OSLO, 'PUT', body={'name': 'OSLO'})
        self.assertEqual(status, 200, body)
        status, body = self.request('/api/sites/' + OSLO, 'PUT', body={'name': 'Bergen'})
        self.assertEqual(status, 200, body)
        self.assertEqual(self.api._resolve_site('bergen'), OSLO, 'the id stays, so a box that holds it still names the site')
        self.assertIsNone(self.api._resolve_site('Oslo'))


class TestEverySaveTakesAName(_Sites):
    FAKE_FIRE = True

    def test_bulk_edit_attributes_sets_the_site_of_the_hosts(self):
        status, body = self.request('/api/devices/bulk-attrs', 'POST', body={'device_ids': ['d3'], 'site': 'oslo'})
        self.assertEqual(status, 200, body)
        self.assertEqual(self.stored(self.api.DEVICES_FILE)['d3']['site'], OSLO)
        status, body = self.request('/api/devices/bulk-attrs', 'POST', body={'device_ids': ['d3'], 'site': 'Paris'})
        self.assertEqual(status, 400, body)
        self.assertEqual(self.stored(self.api.DEVICES_FILE)['d3']['site'], OSLO, 'a refused edit changes nothing')
        status, body = self.request('/api/devices/bulk-attrs', 'POST', body={'device_ids': ['d3'], 'site': ''})
        self.assertEqual(status, 200, body)
        self.assertEqual(self.stored(self.api.DEVICES_FILE)['d3']['site'], '', 'an empty box still clears the site')

    def test_an_auto_placement_rule_places_a_new_host_in_the_site(self):
        rule = {'match_type': 'hostname', 'pattern': '^lon-', 'site': 'London DC'}
        status, body = self.request('/api/config', 'POST', body={'enrol_rules': [rule]})
        self.assertEqual(status, 200, body)
        self.assertEqual(self.stored(self.api.CONFIG_FILE)['enrol_rules'][0]['site'], LONDON)
        self.assertEqual(self.api._apply_enrol_rules('lon-web01', '', '', [])[2], LONDON)
        status, body = self.request('/api/config', 'POST', body={'enrol_rules': [dict(rule, site='Paris')]})
        self.refused((status, body))
        self.assertEqual(self.stored(self.api.CONFIG_FILE)['enrol_rules'][0]['site'], LONDON, 'a refused save changes nothing')

    def test_a_rule_that_was_saved_with_a_name_still_places_the_host_in_a_real_site(self):
        """A rule from before this release holds the text that was typed. A new host gets the id of that site, or none: never text that no list shows."""
        self.put(enrol_rules=[{'match_type': 'hostname', 'pattern': '^lon-', 'site': 'London DC'}, {'match_type': 'hostname', 'pattern': '^par-', 'site': 'Paris'}])
        self.assertEqual(self.api._apply_enrol_rules('lon-web01', '', '', [])[2], LONDON)
        self.assertEqual(self.api._apply_enrol_rules('par-web01', '', '', [])[2], '', 'a site that is gone places the host in none')

    def test_a_role_scoped_to_a_site_admits_its_hosts(self):
        status, body = self.request('/api/roles', 'POST', body={'name': 'london-ops', 'permissions': [], 'scope': {'type': 'sites', 'values': ['London DC']}})
        self.assertEqual(status, 200, body)
        self.assertEqual(body['role']['scope'], {'type': 'sites', 'values': [LONDON]})
        hosts = _hosts()
        self.assertTrue(self.api._device_in_scope(body['role']['scope'], hosts['d1']))
        self.assertFalse(self.api._device_in_scope(body['role']['scope'], hosts['d2']))
        status, body = self.request('/api/roles', 'POST', body={'name': 'paris-ops', 'permissions': [], 'scope': {'type': 'sites', 'values': ['Paris']}})
        self.refused((status, body))
        self.assertEqual([r['name'] for r in (self.stored(self.api.ROLES_FILE).get('roles') or []) if r['name'] == 'paris-ops'], [], 'a role that admits no host is not saved')
        status, body = self.request('/api/roles', 'POST', body={'name': 'mixed-ops', 'permissions': [], 'scope': {'type': 'sites', 'values': ['London DC', 'Paris']}})
        self.refused((status, body))

    def test_a_role_change_takes_a_name_too(self):
        status, body = self.request('/api/roles', 'POST', body={'name': 'any-ops', 'permissions': [], 'scope': {'type': 'sites', 'values': [OSLO]}})
        self.assertEqual(status, 200, body)
        status, body = self.request('/api/roles/any-ops', 'PUT', body={'permissions': [], 'scope': {'type': 'sites', 'values': ['london dc', 'oslo']}})
        self.assertEqual(status, 200, body)
        roles = {r['name']: r for r in self.stored(self.api.ROLES_FILE)['roles']}
        self.assertEqual(roles['any-ops']['scope']['values'], [LONDON, OSLO])

    def test_a_maintenance_window_for_a_site_covers_its_hosts(self):
        start, end = '2031-01-01T00:00:00Z', '2031-01-02T00:00:00Z'
        status, body = self.request('/api/maintenance', 'POST', body={'reason': 'patch night', 'scope': 'site', 'target': 'London DC', 'start': start, 'end': end})
        self.assertEqual(status, 200, body)
        window = body['window']
        self.assertEqual(window['target'], LONDON)
        hosts = _hosts()
        self.assertTrue(self.api._window_applies(window, 'd1', hosts['d1']))
        self.assertFalse(self.api._window_applies(window, 'd2', hosts['d2']))
        status, body = self.request('/api/maintenance', 'POST', body={'reason': 'patch night', 'scope': 'site', 'target': 'Paris', 'start': start, 'end': end})
        self.refused((status, body))
        self.assertEqual(len(self.stored(self.api.MAINT_FILE).get('windows') or []), 1, 'the window that covered no host was not saved')

    def test_an_auto_patch_policy_for_a_site_reaches_its_hosts(self):
        status, body = self.request('/api/autopatch', 'POST', body={'name': 'london nights', 'cron': '0 3 * * 0', 'target': {'type': 'site', 'value': 'london-dc'}})
        self.assertEqual(status, 200, body)
        pols = self.stored(self.api.AUTOPATCH_FILE)['policies']
        self.assertEqual(pols[0]['target'], {'type': 'site', 'value': LONDON})
        self.assertEqual(self.api._autopatch_target_devices(pols[0]['target']), ['d1'])
        status, body = self.request('/api/autopatch', 'POST', body={'name': 'paris nights', 'cron': '0 3 * * 0', 'target': {'type': 'site', 'value': 'Paris'}})
        self.refused((status, body))
        status, body = self.request('/api/autopatch/' + pols[0]['id'], 'PUT', body={'target': {'type': 'site', 'value': 'Oslo'}})
        self.assertEqual(status, 200, body)
        pols = self.stored(self.api.AUTOPATCH_FILE)['policies']
        self.assertEqual(pols[0]['target'], {'type': 'site', 'value': OSLO})
        status, body = self.request('/api/autopatch/' + pols[0]['id'], 'PUT', body={'target': {'type': 'site', 'value': 'Paris'}})
        self.refused((status, body))
        self.assertEqual(self.stored(self.api.AUTOPATCH_FILE)['policies'][0]['target']['value'], OSLO)

    def test_a_ring_of_an_auto_patch_policy_takes_a_name_and_is_not_dropped_for_a_stranger(self):
        rings = [{'name': 'canary', 'selector': {'type': 'site', 'value': 'Oslo'}}, {'name': 'rest', 'selector': {'type': 'remaining'}}]
        status, body = self.request('/api/autopatch', 'POST', body={'name': 'staged', 'cron': '0 3 * * 0', 'target': {'type': 'all'}, 'rings': rings})
        self.assertEqual(status, 200, body)
        pol = self.stored(self.api.AUTOPATCH_FILE)['policies'][0]
        self.assertEqual(pol['rings'][0]['selector'], {'type': 'site', 'value': OSLO})
        self.assertEqual(len(pol['rings']), 2)
        rings[0]['selector']['value'] = 'Paris'
        status, body = self.request('/api/autopatch', 'POST', body={'name': 'staged 2', 'cron': '0 3 * * 0', 'target': {'type': 'all'}, 'rings': rings})
        self.refused((status, body))

    def test_a_rollout_ring_for_a_site_resolves_to_its_hosts(self):
        rings = [{'name': 'canary', 'selector': {'type': 'site', 'value': 'London DC'}}, {'name': 'rest', 'selector': {'type': 'remaining'}}]
        status, body = self.request('/api/rollouts', 'POST', body={'name': 'upgrade london first', 'action': 'upgrade', 'rings': rings})
        self.assertEqual(status, 200, body)
        roll = self.stored(self.api.ROLLOUTS_FILE)['rollouts'][0]
        self.assertEqual(roll['rings'][0]['selector'], {'type': 'site', 'value': LONDON})
        self.assertEqual(self.api._rollout_resolve_ring(roll['rings'][0]['selector'], self.stored(self.api.DEVICES_FILE)), ['d1'])
        rings[0]['selector']['value'] = 'Paris'
        status, body = self.request('/api/rollouts', 'POST', body={'name': 'upgrade paris first', 'action': 'upgrade', 'rings': rings})
        self.refused((status, body))
        self.assertEqual(len(self.stored(self.api.ROLLOUTS_FILE)['rollouts']), 1)

    def test_a_notification_scope_takes_a_name(self):
        scope = {'type': 'sites', 'values': ['London DC']}
        hook = {'url': 'https://hooks.example.com/london', 'name': 'london', 'scope_filter': scope}
        route = {'name': 'london mail', 'recipients': 'alice@example.com', 'scope_filter': scope}
        status, body = self.request('/api/config', 'POST', body={'webhook_urls': [hook], 'smtp_scope_filter': scope, 'email_routes': [route]})
        self.assertEqual(status, 200, body)
        cfg = self.stored(self.api.CONFIG_FILE)
        want = {'type': 'sites', 'values': [LONDON]}
        self.assertEqual(cfg['webhook_urls'][0]['scope_filter'], want)
        self.assertEqual(cfg['smtp_scope_filter'], want)
        self.assertEqual(cfg['email_routes'][0]['scope_filter'], want)
        hosts = _hosts()
        self.assertTrue(self.api._dest_scope_allows(cfg['webhook_urls'][0], (hosts['d1'], LONDON, None)), 'an event of a London host reaches the destination')
        self.assertFalse(self.api._dest_scope_allows(cfg['webhook_urls'][0], (hosts['d2'], OSLO, None)), 'an event of an Oslo host does not')
        for body_in in ({'webhook_urls': [dict(hook, scope_filter={'type': 'sites', 'values': ['Paris']})]},
                        {'smtp_scope_filter': {'type': 'sites', 'values': ['Paris']}},
                        {'email_routes': [dict(route, scope_filter={'type': 'sites', 'values': ['Paris']})]}):
            with self.subTest(body=list(body_in)):
                self.refused(self.request('/api/config', 'POST', body=body_in))

    def test_a_personal_notification_scope_takes_a_name(self):
        status, body = self.request('/api/my/notify-prefs', 'POST', body={'enabled': True, 'email': 'alice@example.com', 'scope_filter': {'type': 'sites', 'values': ['oslo']}})
        self.assertEqual(status, 200, body)
        self.assertEqual(self.stored(self.api.USER_NOTIFY_FILE)['admin']['scope_filter'], {'type': 'sites', 'values': [OSLO]})
        self.refused(self.request('/api/my/notify-prefs', 'POST', body={'enabled': True, 'scope_filter': {'type': 'sites', 'values': ['Paris']}}))

    def test_the_reach_of_a_vpn_tunnel_takes_a_name(self):
        status, body = self.request('/api/vpn-default-template', 'POST', body={'reach_scope_type': 'site', 'reach_scope_value': 'London DC'})
        self.assertEqual(status, 200, body)
        self.assertEqual(body['template']['reach_scope_value'], LONDON)
        self.refused(self.request('/api/vpn-default-template', 'POST', body={'reach_scope_type': 'site', 'reach_scope_value': 'Paris'}))
        status, body = self.request('/api/vpn-tunnels', 'POST', body={'name': 'road warrior', 'reach_scope_type': 'site', 'reach_scope_value': 'Oslo'})
        self.assertIn(status, (200, 201), body)
        tunnel = self.stored(self.api.VPN_FILE)['tunnels'][0]
        self.assertEqual(tunnel['reach_scope_value'], OSLO)
        self.assertEqual([d['id'] for d in self.api._vpn_reach_devices(tunnel)], ['d2'], 'the tunnel reaches the hosts of that site')
        self.refused(self.request('/api/vpn-tunnels', 'POST', body={'name': 'lost', 'reach_scope_type': 'site', 'reach_scope_value': 'Paris'}))
        self.assertEqual(len(self.stored(self.api.VPN_FILE)['tunnels']), 1)
        status, body = self.request('/api/vpn-tunnels/' + tunnel['id'], 'PATCH', body={'reach_scope_type': 'site', 'reach_scope_value': 'london-dc'})
        self.assertEqual(status, 200, body)
        self.assertEqual(self.stored(self.api.VPN_FILE)['tunnels'][0]['reach_scope_value'], LONDON)
        self.refused(self.request('/api/vpn-tunnels/' + tunnel['id'], 'PATCH', body={'reach_scope_value': 'Paris'}))
        status, body = self.request('/api/vpn-tunnels/' + tunnel['id'], 'PATCH', body={'name': 'renamed'})
        self.assertEqual(status, 200, body)
        self.assertEqual(self.stored(self.api.VPN_FILE)['tunnels'][0]['reach_scope_value'], LONDON, 'an edit that leaves the scope alone keeps it')

    def test_a_scoped_credential_for_a_site_applies_to_its_hosts(self):
        self.api._cmdb_require_unlocked = lambda: (b'\x07' * 32, {})
        status, body = self.request('/api/scoped-credentials', 'POST', body={'scope_type': 'site', 'scope_value': 'London DC', 'label': 'site root', 'username': 'root', 'password': 'pw-1'})
        self.assertIn(status, (200, 201), body)
        cred = self.stored(self.api.SCOPED_VAULT_FILE)['creds'][0]
        self.assertEqual(cred['scope_value'], LONDON)
        hosts = _hosts()
        self.assertTrue(self.api._scoped_cred_applies(cred, hosts['d1']))
        self.assertFalse(self.api._scoped_cred_applies(cred, hosts['d2']))
        self.refused(self.request('/api/scoped-credentials', 'POST', body={'scope_type': 'site', 'scope_value': 'Paris', 'label': 'x', 'password': 'pw-2'}))
        status, body = self.request('/api/scoped-credentials', 'POST', body={'scope_type': 'group', 'scope_value': 'prod', 'label': 'group', 'password': 'pw-3'})
        self.assertIn(status, (200, 201), body)
        self.assertEqual(self.stored(self.api.SCOPED_VAULT_FILE)['creds'][1]['scope_value'], 'prod', 'a group is still typed as a group')

    def test_a_smart_group_rule_for_a_site_matches_its_hosts(self):
        status, body = self.request('/api/smart-groups', 'POST', body={'name': 'london', 'rules': {'site': 'London DC'}})
        self.assertEqual(status, 201, body)
        group = self.stored(self.api.SMART_GROUPS_FILE)['london']
        self.assertEqual(group['rules'], {'site': LONDON})
        self.assertEqual(group['members'], ['d1'])
        self.refused(self.request('/api/smart-groups', 'POST', body={'name': 'paris', 'rules': {'site': 'Paris'}}))

    def test_the_scope_of_an_api_key_takes_a_name(self):
        status, body = self.request('/api/apikeys', 'POST', body={'name': 'london only', 'role': 'viewer', 'scope': {'type': 'sites', 'values': ['London DC']}})
        self.assertEqual(status, 201, body)
        stored = self.stored(self.api.APIKEYS_FILE)
        scopes = [v.get('scope') for v in (stored.values() if isinstance(stored, dict) else stored) if isinstance(v, dict) and v.get('scope')]
        self.assertEqual(scopes, [{'type': 'sites', 'values': [LONDON]}])
        self.refused(self.request('/api/apikeys', 'POST', body={'name': 'paris only', 'role': 'viewer', 'scope': {'type': 'sites', 'values': ['Paris']}}))


# ── the census ────────────────────────────────────────────────────────────────

# Every function of server/cgi-bin that compares a host's `site` with another value, and where that value comes from. A person types a site into a box; a value that is stored from
# a box has been through `_resolve_site`, and one that comes from the registry, a menu or the token of a portal is an id already. A new comparison fails this test until it is listed.
TYPED_AND_RESOLVED = {
    '_smart_group_match': 'a smart group rule: _validate_smart_rules',
    '_device_in_scope': 'a role, an API key, a baseline, a notification and a report scope: _clean_role_body, _validate_key_scope, _clean_scope_filter, the personal subscription',
    '_scoped_cred_applies': 'a scoped credential: handle_scoped_credentials_add',
    '_window_applies': 'a maintenance window: _validate_maintenance_body',
    '_autopatch_target_devices': 'an auto-patch policy: handle_autopatch_create and handle_autopatch_update',
    '_rollout_resolve_ring': 'a rollout ring: handle_rollouts_create, and an auto-patch ring: _autopatch_clean_rings',
    'handle_ansible_playbook_run': 'the target of a playbook run, resolved where it is used',
}
AN_ID_ALREADY = {
    'handle_site_delete': 'the id of the site that is deleted',
    'handle_device_site': 'the id that the page sends is looked up in the registry on the line above (an unknown one is refused); the comparison only asks whether the host\'s site changes, for a key limited to part of the fleet',
    'handle_time_entries': 'the Billing page filters by a menu of ids',
    'handle_invoices': 'the Billing page filters by a menu of ids',
    'handle_quotes': 'the Billing page filters by a menu of ids',
    '_in_scope': 'the network map picks from the ids its own response lists',
    'handle_portal_tickets': 'the site of the portal token',
    '_find': 'the site of the portal token',
    'handle_ipam_subnets': 'the scope of the caller (ids) against a subnet whose site the create call checked against the registry',
    '_build_fleet_report': 'the site of a saved report, chosen from a menu of ids',
}
# The functions that save a typed value and the helper each asks. Every one has to name one of them.
SAVES = {
    'api.py': {
        '_apply_enrol_rules': '_resolve_site', 'handle_config_save': '_site_id_or_400', '_clean_role_body': '_resolve_sites', '_validate_key_scope': '_site_ids_or_400',
        '_clean_scope_filter': '_site_ids_or_400', 'handle_my_notify_prefs': '_site_ids_or_400', '_validate_maintenance_body': '_site_id_or_400',
        'handle_autopatch_create': '_site_id_or_400', 'handle_autopatch_update': '_site_id_or_400', '_autopatch_clean_rings': '_site_id_or_400',
        '_validate_smart_rules': '_site_id_or_400', 'handle_ansible_playbook_run': '_resolve_site',
    },
    'fleet_ops_handlers.py': {'handle_devices_bulk_attrs': '_resolve_site'},
    'provisioning_handlers.py': {'handle_rollouts_create': '_site_id_or_400'},
    'vpn_handlers.py': {'handle_vpn_default_template': '_site_id_or_400', 'handle_vpn_tunnel_create': '_site_id_or_400', 'handle_vpn_tunnel_update': '_site_id_or_400'},
    'cmdb_handlers.py': {'handle_scoped_credentials_add': '_site_id_or_400'},
}


def _reads_a_site(node):
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'get' and node.args:
        a = node.args[0]
        return isinstance(a, ast.Constant) and a.value in ('site', 'site_id')
    if isinstance(node, ast.Subscript):
        return isinstance(node.slice, ast.Constant) and node.slice.value in ('site', 'site_id')
    if isinstance(node, ast.BoolOp):
        return any(_reads_a_site(v) for v in node.values)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'str' and node.args:
        return _reads_a_site(node.args[0])
    return False


def functions_that_compare_a_hosts_site():
    found = {}
    for path in sorted(CGI.glob('*.py')):
        src = path.read_text(encoding='utf-8')
        if "'site'" not in src and "'site_id'" not in src:
            continue
        tree = ast.parse(src)
        parents = {}
        for p in ast.walk(tree):
            for c in ast.iter_child_nodes(p):
                parents[c] = p
        for n in ast.walk(tree):
            if isinstance(n, ast.Compare) and any(_reads_a_site(o) for o in [n.left] + list(n.comparators)):
                f = n
                while f in parents:
                    f = parents[f]
                    if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        found.setdefault(f.name, set()).add(path.name)
                        break
    return found


class TestTheCensus(unittest.TestCase):

    def test_every_comparison_of_a_hosts_site_is_classified(self):
        found = functions_that_compare_a_hosts_site()
        self.assertGreater(len(found), 10, 'the census looked at nothing')
        listed = set(TYPED_AND_RESOLVED) | set(AN_ID_ALREADY)
        self.assertEqual(sorted(set(found) - listed), [], 'a function compares the site of a host with a value: is that value typed by a person? If so it goes through _resolve_site at the save and is listed in TYPED_AND_RESOLVED; if it is an id already, list it in AN_ID_ALREADY with where it comes from')
        self.assertEqual(sorted(listed - set(found)), [], 'a listed function no longer compares a host site: remove it from the list')

    def test_the_two_lists_do_not_overlap(self):
        self.assertEqual(set(TYPED_AND_RESOLVED) & set(AN_ID_ALREADY), set())

    def test_every_save_of_a_typed_site_asks_the_helper(self):
        from srcpin import py_function
        asked = 0
        for module, funcs in SAVES.items():
            src = (CGI / module).read_text(encoding='utf-8')
            for fn, helper in funcs.items():
                with self.subTest(module=module, fn=fn):
                    body = py_function(src, fn)
                    self.assertIn(helper, body, f'{fn} saves a site that a person typed and does not ask {helper}')
                    asked += 1
        self.assertEqual(asked, sum(len(f) for f in SAVES.values()), 'every listed save was inspected')
        self.assertGreaterEqual(asked, 18)

    def test_the_saves_cover_every_typed_function_of_the_census(self):
        saved = {fn for funcs in SAVES.values() for fn in funcs}
        # `_device_in_scope`, `_smart_group_match`, `_scoped_cred_applies`, `_window_applies`, `_autopatch_target_devices` and `_rollout_resolve_ring` match; their values are saved by the functions above
        matchers = {'_device_in_scope', '_smart_group_match', '_scoped_cred_applies', '_window_applies', '_autopatch_target_devices', '_rollout_resolve_ring'}
        self.assertEqual(sorted(set(TYPED_AND_RESOLVED) - matchers - saved), [])


if __name__ == '__main__':
    unittest.main()
