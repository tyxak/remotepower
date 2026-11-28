#!/usr/bin/env python3
"""8.0.2: three settings that said one thing and did another.

1. GET /api/security/diag, the endpoint the retention guide offers as evidence, reported `metric_samples_retention_days` as 30 when the setting was unset. The sweep reads unset as 0
   and trims nothing by age, so on SQLite and Postgres the metric samples grow without a limit while the evidence said 30 days.
2. Adding or removing a cloud account on the Cloud import card posted every account as {provider, region, access_key_id}, so the server dropped every Azure and GCP account that had
   been saved through the API (their identifiers are other fields).
3. Notification sandbox mode (`notifications_test_mode`) holds back webhooks (a dry-run line) and every e-mail, but the browser push sender never read the flag: a staging copy of a
   backup pushed its high and critical alerts to the browsers of the real accounts that had subscribed.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-settings-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402
from srcpin import js_function  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
APP = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
NODE = shutil.which('node')


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


class TestTheDiagReportsWhatTheSweepApplies(RequestCase):

    def diag(self):
        status, body = self.request('/api/security/diag')
        self.assertEqual(status, 200, body)
        return body

    def test_an_unset_metric_retention_reads_zero_like_the_sweep(self):
        self.put()
        self.assertEqual(self.diag()['metric_samples_retention_days'], 0)
        self.assertIsNone(self.api._retention_cutoff({}, 'metric_samples_retention_days'), 'the sweep trims nothing by age when it is unset')

    def test_a_set_value_is_reported_as_set(self):
        self.put(metric_samples_retention_days=45)
        self.assertEqual(self.diag()['metric_samples_retention_days'], 45)
        self.assertIsNotNone(self.api._retention_cutoff({'metric_samples_retention_days': 45}, 'metric_samples_retention_days'))

    def test_the_other_day_settings_still_read_as_they_did(self):
        self.put()
        d = self.diag()
        self.assertEqual(d['audit_log_retention_days'], 90, 'the one setting whose default is not 0')
        for k in ('history_retention_days', 'fleet_events_retention_days', 'webhook_log_retention_days', 'monitor_history_retention_days', 'alerts_retention_days'):
            self.assertEqual(d[k], 0, k)


@unittest.skipUnless(NODE, 'node is needed to run the page script')
class TestTheCloudAccountsSurviveTheirOwnPage(RequestCase):

    ACCOUNTS = [
        {'provider': 'azure', 'tenant_id': 't-1', 'client_id': 'c-1', 'subscription_id': 's-1', 'region': 'westeurope', 'secret_key': 'azure-secret'},
        {'provider': 'gcp', 'project_id': 'p-1', 'client_email': 'svc@p-1.example.com', 'secret_key': 'gcp-secret'},
        {'provider': 'aws', 'region': 'eu-west-1', 'access_key_id': 'AKIAEXAMPLE', 'secret_key': 'aws-secret'},
    ]

    def stored(self):
        self.api._LOAD_CACHE.clear()
        return self.api.load(self.api.CONFIG_FILE).get('cloud_accounts') or []

    def page_payload(self, accounts):
        """What the Cloud import card posts when `accounts` is what GET /api/config returned (the secrets never come back)."""
        code = r"""
let _cloudAccounts = %(accounts)s;
let posted = null;
async function api(method, path, body) { posted = {method, path, body}; return {ok: true}; }
%(const)s
%(fn)s
_saveCloudAccounts().then(() => console.log(JSON.stringify(posted)));
""" % {'accounts': json.dumps(accounts),
       'const': [l for l in APP.splitlines() if l.startswith('const _CLOUD_ID_FIELDS')][0] if 'const _CLOUD_ID_FIELDS' in APP else '',
       'fn': 'async ' + js_function(APP, '_saveCloudAccounts')}
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / 'run.js'
            f.write_text(code, encoding='utf-8')
            r = subprocess.run([NODE, str(f)], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout.strip().splitlines()[-1])

    def setUp(self):
        super().setUp()
        self.put(cloud_accounts=[dict(a) for a in self.ACCOUNTS])

    def shown_by_the_page(self):
        status, body = self.request('/api/config')
        self.assertEqual(status, 200, body)
        return body['cloud_accounts']

    def test_the_page_posts_every_identifier_it_was_given(self):
        shown = self.shown_by_the_page()
        self.assertEqual({a['provider'] for a in shown}, {'azure', 'gcp', 'aws'})
        posted = self.page_payload(shown)
        self.assertEqual((posted['method'], posted['path']), ('POST', '/config'))
        by = {a['provider']: a for a in posted['body']['cloud_accounts']}
        self.assertEqual({k: by['azure'][k] for k in ('tenant_id', 'client_id', 'subscription_id', 'region')},
                         {'tenant_id': 't-1', 'client_id': 'c-1', 'subscription_id': 's-1', 'region': 'westeurope'})
        self.assertEqual({k: by['gcp'][k] for k in ('project_id', 'client_email')}, {'project_id': 'p-1', 'client_email': 'svc@p-1.example.com'})
        self.assertEqual({k: by['aws'][k] for k in ('region', 'access_key_id')}, {'region': 'eu-west-1', 'access_key_id': 'AKIAEXAMPLE'})
        self.assertNotIn('secret_key', by['azure'], 'the page never has a stored secret to send back')

    def test_a_save_from_the_page_keeps_every_account_and_its_secret(self):
        posted = self.page_payload(self.shown_by_the_page())
        status, body = self.request('/api/config', 'POST', body=posted['body'])
        self.assertEqual(status, 200, body)
        kept = {a['provider']: a for a in self.stored()}
        self.assertEqual(sorted(kept), ['aws', 'azure', 'gcp'], 'the Azure and the GCP account used to be dropped here')
        self.assertEqual(kept['azure']['secret_key'], 'azure-secret')
        self.assertEqual(kept['gcp']['secret_key'], 'gcp-secret')
        self.assertEqual(kept['azure']['subscription_id'], 's-1')

    def test_removing_one_account_keeps_the_others(self):
        shown = [a for a in self.shown_by_the_page() if a['provider'] != 'aws']
        posted = self.page_payload(shown)
        status, body = self.request('/api/config', 'POST', body=posted['body'])
        self.assertEqual(status, 200, body)
        kept = {a['provider']: a for a in self.stored()}
        self.assertEqual(sorted(kept), ['azure', 'gcp'])
        self.assertEqual(kept['gcp']['secret_key'], 'gcp-secret')

    def test_a_newly_typed_secret_still_goes_with_its_account(self):
        shown = self.shown_by_the_page() + [{'provider': 'hetzner', 'region': '', 'access_key_id': '', 'secret_key': 'hcloud-token', 'secret_key_set': True}]
        posted = self.page_payload(shown)
        h = [a for a in posted['body']['cloud_accounts'] if a['provider'] == 'hetzner'][0]
        self.assertEqual(h, {'provider': 'hetzner', 'secret_key': 'hcloud-token'})
        status, body = self.request('/api/config', 'POST', body=posted['body'])
        self.assertEqual(status, 200, body)
        self.assertEqual(len(self.stored()), 4)


class TestSandboxModeHoldsBackBrowserPush(RequestCase):
    FAKE_FIRE = False

    def setUp(self):
        super().setUp()
        import webpush
        self.pushed = []
        self.log = []
        self.addCleanup(setattr, webpush, 'send', webpush.send)
        webpush.send = lambda sub, payload, pem, subject, opener=None: (self.pushed.append(sub.get('endpoint')) or 201)
        self.api._log_webhook = lambda event, url, status, detail='': self.log.append((event, url, status))
        self.api._webpush_cfg = lambda: (True, 'pem', 'pub', 'mailto:ops@example.org')
        self.api._account_may_see = lambda *a, **k: True
        self.api._subscription_refused = lambda *a, **k: ''
        self.api._url_targets_local_or_meta = lambda *a, **k: False
        self.api.save(self.api.PUSH_SUBS_FILE, {'admin': [{'endpoint': 'https://203.0.113.5/push/abc', 'keys': {'p256dh': 'x', 'auth': 'y'}}]})
        self.api.save(self.api.DEVICES_FILE, {'d1': {'id': 'd1', 'name': 'web01', 'os': 'Debian 12', 'token': 't', 'monitored': True, 'last_seen': 2_000_000_000}})
        self.api._LOAD_CACHE.clear()

    def configure(self, test_mode):
        self.api.save(self.api.CONFIG_FILE, {'notifications_test_mode': test_mode, 'webpush_enabled': True})
        self.api._LOAD_CACHE.clear()

    def test_with_the_sandbox_off_a_critical_alert_is_pushed(self):
        self.configure(False)
        self.api.fire_webhook('device_offline', {'device_id': 'd1', 'name': 'web01'})
        self.assertEqual(self.pushed, ['https://203.0.113.5/push/abc'])

    def test_with_the_sandbox_on_nothing_is_pushed_and_a_dry_run_is_logged(self):
        self.configure(True)
        self.api.fire_webhook('device_offline', {'device_id': 'd1', 'name': 'web01'})
        self.assertEqual(self.pushed, [], 'a staging copy of a backup must not reach the real browsers')
        self.assertIn(('device_offline', '(browser push)', 'dry-run'), self.log)

    def test_the_sender_itself_holds_back_every_caller(self):
        self.configure(True)
        self.assertEqual(self.api._webpush_send_all('RemotePower: critical', 'x', event='device_offline', payload={'device_id': 'd1'}), 0)
        self.assertEqual(self.pushed, [])

    def test_without_a_subscription_the_sandbox_logs_nothing(self):
        self.configure(True)
        self.api.save(self.api.PUSH_SUBS_FILE, {})
        self.api._LOAD_CACHE.clear()
        self.assertEqual(self.api._webpush_send_all('t', 'b', event='device_offline', payload={'device_id': 'd1'}), 0)
        self.assertEqual(self.log, [], 'a line for a push that has nobody to go to would only be noise')

    def test_the_self_test_and_the_guides_say_so(self):
        text = (ROOT / 'server' / 'cgi-bin' / 'detection_selftest_handlers.py').read_text(encoding='utf-8')
        self.assertIn('no webhook/email/push is actually sent', text)
        for name in ('detection-selftest.md', 'webhooks.md', 'settings.md'):
            self.assertIn('browser push', (ROOT / 'docs' / name).read_text(encoding='utf-8'), name)


if __name__ == '__main__':
    unittest.main()
