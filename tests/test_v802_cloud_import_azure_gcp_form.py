#!/usr/bin/env python3
"""8.0.2: the Cloud import card has a form for Azure and Google Cloud.

The server has taken Azure and Google Cloud accounts since 6.4.2 (`_CLOUD_PROVIDER_FIELDS`: a tenant, a client and a subscription and a client secret; a project, the e-mail of a service account and
its private key) and imports from them, but the card had fields for AWS, Hetzner and DigitalOcean only, so those two clouds could be set up through the API and nowhere else. This holds the form:

* the markup: the five providers in the select, an input group for each identifier with its label, hidden until its provider is chosen (the AWS pair stays visible, as it was);
* the script, run under node with a stand-in page: which groups and which secret label each provider shows, the account each provider adds (the fields the server asks for and nothing
  else), the refusals before anything is sent, and the list row, which shows the subscription or the project where the AWS key id used to be the only identifier;
* the round trip: the payloads that the script builds are posted to the real application and come back as accounts with their identifiers and a stored secret that is never returned.
"""
import json
import pathlib
import re
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402
from srcpin import balanced_block, js_function  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
# the shape of a pasted `private_key` value (the two characters \n between the lines), with nothing in it: written in pieces so that a secret scan does not take the test for a key
FAKE_KEY = '-----BEGIN ' + 'PRIVATE KEY-----' + '\\nAAA\\n' + '-----END ' + 'PRIVATE KEY-----' + '\\n'
JS = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
HTML = (ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')
_NODE = shutil.which('node')

_DRIVER = r'''
const store = {};
const els = (id) => (store[id] = store[id] || { id, value: '', textContent: '', innerHTML: '', _hidden: false,
  classList: { toggle(c, on) { if (c === 'hidden') store[id]._hidden = !!on; } } });
const document = { getElementById: (id) => els(id) };
const toasts = [], posts = [];
const toast = (m, kind) => toasts.push([m, kind]);
const failToast = (r) => toasts.push(['FAIL', r]);
const loadSettings = () => {};
const escHtml = (s) => String(s); const _icon = () => '';
const api = async (method, path, body) => { posts.push([method, path, JSON.parse(JSON.stringify(body))]); return { ok: true }; };
%(consts)s
let _cloudAccounts = [];
%(fns)s
async function main() {
  const out = { groups: {}, rows: null, adds: {}, refusals: {} };
  const fill = (m) => { for (const k of Object.keys(store)) if (k.startsWith('cloud-')) store[k].value = ''; for (const [k, v] of Object.entries(m)) els(k).value = v; };
  for (const p of ['aws', 'azure', 'gcp', 'hetzner', 'digitalocean']) {
    fill({ 'cloud-provider': p });
    cloudProviderChanged();
    out.groups[p] = { shown: %(groups)s.filter((g) => !els(`cloud-${g}-grp`)._hidden), label: els('cloud-secret-label').textContent };
  }
  const cases = {
    aws:     { 'cloud-provider': 'aws', 'cloud-region': ' eu-west-1 ', 'cloud-akid': 'AKIA1', 'cloud-secret': 's1' },
    azure:   { 'cloud-provider': 'azure', 'cloud-tenant': 't-1', 'cloud-client': 'c-1', 'cloud-sub': 's-1', 'cloud-secret': 'sec' },
    gcp:     { 'cloud-provider': 'gcp', 'cloud-project': 'proj-1', 'cloud-email': 'sa@proj-1.iam.gserviceaccount.com', 'cloud-secret': %(key)s },
    hetzner: { 'cloud-provider': 'hetzner', 'cloud-secret': 'tok' },
  };
  for (const [name, m] of Object.entries(cases)) {
    _cloudAccounts = []; posts.length = 0; fill(m);
    await addCloudAccount();
    out.adds[name] = posts.length ? posts[0][2].cloud_accounts : null;
  }
  const refusals = {
    aws_no_region:  { 'cloud-provider': 'aws', 'cloud-akid': 'A', 'cloud-secret': 'x' },
    azure_no_tenant: { 'cloud-provider': 'azure', 'cloud-client': 'c', 'cloud-sub': 's', 'cloud-secret': 'x' },
    azure_no_secret: { 'cloud-provider': 'azure', 'cloud-tenant': 't', 'cloud-client': 'c', 'cloud-sub': 's' },
    gcp_no_project: { 'cloud-provider': 'gcp', 'cloud-email': 'e', 'cloud-secret': 'x' },
    gcp_no_key:     { 'cloud-provider': 'gcp', 'cloud-project': 'p', 'cloud-email': 'e' },
    hetzner_no_token: { 'cloud-provider': 'hetzner' },
  };
  for (const [name, m] of Object.entries(refusals)) {
    _cloudAccounts = []; posts.length = 0; toasts.length = 0; fill(m);
    await addCloudAccount();
    out.refusals[name] = { sent: posts.length, toast: toasts.length ? toasts[0][0] : null, kept: _cloudAccounts.length };
  }
  renderCloudAccounts([{ provider: 'azure', subscription_id: 'sub-9', secret_key_set: true }, { provider: 'gcp', project_id: 'proj-9', secret_key_set: true },
                       { provider: 'aws', region: 'eu-west-1', access_key_id: 'AKIA9', secret_key_set: true }]);
  out.rows = els('cloud-accounts-list').innerHTML;
  process.stdout.write(JSON.stringify(out));
}
main();
'''


def _run():
    # balanced_block returns the text from the anchor through the closing bracket
    consts = '\n'.join(balanced_block(JS, 'const ' + n + ' = ', '{' if n == '_CLOUD_FORM' else '[', '}' if n == '_CLOUD_FORM' else ']') + ';'
                       for n in ('_CLOUD_FORM', '_CLOUD_GROUPS', '_CLOUD_ID_FIELDS'))
    def fn(name):
        text = js_function(JS, name)       # starts at `function`, so an `async` before it has to be put back
        return ('async ' + text) if re.search(r'async\s+function\s+' + re.escape(name) + r'\b', JS) else text
    fns = '\n'.join(fn(n) for n in ('renderCloudAccounts', '_saveCloudAccounts', 'cloudProviderChanged', 'addCloudAccount'))
    src = _DRIVER % {'consts': consts, 'fns': fns, 'groups': "['region', 'akid', 'tenant', 'client', 'sub', 'project', 'email']", 'key': json.dumps(FAKE_KEY)}
    out = subprocess.run([_NODE, '-e', src], capture_output=True, timeout=60)
    assert out.returncode == 0, out.stderr.decode()[-1200:]
    return json.loads(out.stdout.decode())


class TestTheMarkup(unittest.TestCase):
    def test_the_select_offers_the_five_providers(self):
        sel = re.search(r'<select id="cloud-provider".*?</select>', HTML, re.S).group(0)
        self.assertEqual(re.findall(r'<option value="([a-z]+)">', sel), ['aws', 'azure', 'gcp', 'hetzner', 'digitalocean'])

    def test_each_identifier_has_a_labelled_input_and_the_new_ones_start_hidden(self):
        for g in ('region', 'akid', 'tenant', 'client', 'sub', 'project', 'email'):
            with self.subTest(g):
                m = re.search(r'<div class="form-group[^"]*" id="cloud-%s-grp">(.*?)</div>' % g, HTML, re.S)
                self.assertIsNotNone(m, f'no group cloud-{g}-grp')
                self.assertIn(f'<label for="cloud-{"%s" % g}"', m.group(1))
                self.assertIn(f'id="cloud-{g}"', m.group(1))
                hidden = 'hidden' in re.search(r'<div class="([^"]*)" id="cloud-%s-grp"' % g, HTML).group(1).split()
                self.assertEqual(hidden, g not in ('region', 'akid'), 'the AWS pair shows first, as it did; every other group starts hidden')


@unittest.skipUnless(_NODE, 'node not installed')
class TestTheScript(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = _run()

    def test_each_provider_shows_its_groups_and_its_secret_label(self):
        g = self.out['groups']
        self.assertEqual(g['aws'], {'shown': ['region', 'akid'], 'label': 'Secret access key'})
        self.assertEqual(g['azure'], {'shown': ['tenant', 'client', 'sub'], 'label': 'Client secret'})
        self.assertEqual(g['gcp'], {'shown': ['project', 'email'], 'label': 'Private key'})
        self.assertEqual(g['hetzner'], {'shown': [], 'label': 'API token'})
        self.assertEqual(g['digitalocean'], {'shown': [], 'label': 'API token'})

    def test_each_provider_adds_the_fields_the_server_asks_for_and_nothing_else(self):
        a = self.out['adds']
        self.assertEqual(a['aws'], [{'provider': 'aws', 'region': 'eu-west-1', 'access_key_id': 'AKIA1', 'secret_key': 's1'}])
        self.assertEqual(a['azure'], [{'provider': 'azure', 'tenant_id': 't-1', 'client_id': 'c-1', 'subscription_id': 's-1', 'secret_key': 'sec'}])
        self.assertEqual(a['gcp'], [{'provider': 'gcp', 'project_id': 'proj-1', 'client_email': 'sa@proj-1.iam.gserviceaccount.com',
                                     'secret_key': FAKE_KEY}])
        self.assertEqual(a['hetzner'], [{'provider': 'hetzner', 'secret_key': 'tok'}])

    def test_a_missing_field_is_refused_before_anything_is_sent(self):
        want = {'aws_no_region': 'Region and access key ID required', 'azure_no_tenant': 'Tenant ID, client ID and subscription ID required',
                'azure_no_secret': 'Client secret required', 'gcp_no_project': 'Project ID and service account e-mail required',
                'gcp_no_key': 'Private key required', 'hetzner_no_token': 'API token required'}
        for name, msg in want.items():
            with self.subTest(name):
                self.assertEqual(self.out['refusals'][name], {'sent': 0, 'toast': msg, 'kept': 0})

    def test_the_list_shows_the_identifier_of_each_provider(self):
        rows = self.out['rows']
        for ident in ('sub-9', 'proj-9', 'AKIA9'):
            self.assertIn(f'<code>{ident}</code>', rows)

    def test_every_message_has_a_dictionary_entry(self):
        i18n = (ROOT / 'server' / 'html' / 'static' / 'js' / 'i18n.js').read_text(encoding='utf-8')
        for msg in ('Tenant ID, client ID and subscription ID required', 'Project ID and service account e-mail required', 'Client secret required', 'Private key required',
                    'Tenant ID', 'Subscription ID', 'Project ID', 'Service account e-mail', 'Client secret', 'Private key'):
            with self.subTest(msg):
                m = re.search(r'^\s*"' + re.escape(msg) + r'": \{(.*?)\},?\s*$', i18n, re.M)
                self.assertIsNotNone(m, 'no entry')
                self.assertEqual(sorted(re.findall(r'"(zh|hi|es|ar|de|fr)":', m.group(1))), ['ar', 'de', 'es', 'fr', 'hi', 'zh'])


@unittest.skipUnless(_NODE, 'node not installed')
class TestTheRoundTrip(unittest.TestCase):
    """The payloads the script builds, posted to the real application."""

    def test_the_server_stores_what_the_form_sends_and_never_returns_a_secret(self):
        accounts = _run()['adds']
        payload = [accounts['aws'][0], accounts['azure'][0], accounts['gcp'][0], accounts['hetzner'][0]]
        out = real_stack.run(r'''
payload = %s
r = call('POST', '/api/config', SESS['admin'], {'cloud_accounts': payload})
out['saved'] = r[0]
got = call('GET', '/api/config', SESS['admin'])[1]['cloud_accounts']
out['got'] = got
out['stored'] = [{k: v for k, v in a.items() if k != 'secret_key'} | {'has_secret': bool(a.get('secret_key'))} for a in get('CONFIG_FILE').get('cloud_accounts', [])]
# a save that omits the secrets (the page after a reload) keeps them
again = [{k: v for k, v in a.items() if k != 'secret_key'} for a in payload]
call('POST', '/api/config', SESS['admin'], {'cloud_accounts': again})
out['kept'] = [bool(a.get('secret_key')) for a in get('CONFIG_FILE').get('cloud_accounts', [])]
''' % json.dumps(payload))
        self.assertEqual(out['saved'], 200)
        by = {a['provider']: a for a in out['got']}
        self.assertEqual(sorted(by), ['aws', 'azure', 'gcp', 'hetzner'])
        self.assertEqual((by['azure']['tenant_id'], by['azure']['client_id'], by['azure']['subscription_id']), ('t-1', 'c-1', 's-1'))
        self.assertEqual((by['gcp']['project_id'], by['gcp']['client_email']), ('proj-1', 'sa@proj-1.iam.gserviceaccount.com'))
        for a in out['got']:
            self.assertTrue(a['secret_key_set'])
            self.assertNotIn('secret_key', a)
        self.assertTrue(all(s['has_secret'] for s in out['stored']))
        self.assertEqual(out['kept'], [True, True, True, True], 'a save without the secrets must keep the stored ones')


if __name__ == '__main__':
    unittest.main()
