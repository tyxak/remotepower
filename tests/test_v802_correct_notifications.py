#!/usr/bin/env python3
"""8.0.2: the notification paths say what they did.

  * Server Status, "Webhook delivery - outbound": the log holds more than webhook deliveries. A digest line is a delivery held for later, a dry-run line one that a sandbox or a destination in
    test mode did not send, and the e-mail lines (event "<name> (email)") are the mail server's; counted as attempts that were not delivered, two webhook 200s with two e-mail ok lines and a
    digest line read as 2 of 5, 40 percent, under the 90 percent alert line.
  * A retry from the dead-letter queue answered "1 delivered" whenever the dispatcher returned, and the dispatcher swallows its failures: a receiver that still refused, an address the
    server will not send to, a destination missing its token and a destination whose filters now hold the event back were all "delivered", the entry was dropped and a new one was parked
    with its tries back at 1. The retry reads what the delivery logged, keeps a failed entry where it is with its tries counted, and parks no second copy.
"""
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-notify-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


class TestTheDeliveryRateCountsWebhookDeliveries(RequestCase):

    def lines(self, rows):
        now = int(time.time())
        self.api.save(self.api.WEBHOOK_LOG_FILE, {'entries': [dict(ts=now - 60, event=ev, url=url, status=st, detail='') for ev, url, st in rows]})
        self.api._LOAD_CACHE.clear()

    def rate(self):
        status, data = self.request('/api/self/status')
        self.assertEqual(status, 200, data)
        return data['webhooks']['last_24h']

    def test_mail_digest_and_dry_run_lines_are_not_attempts(self):
        self.lines([('device_offline', 'https://hooks.example.com/a', '200'),
                    ('device_online', 'https://hooks.example.com/a', '200'),
                    ('device_offline (email)', '', 'ok'),
                    ('device_online (email)', '', 'ok'),
                    ('disk_warning', 'https://hooks.example.com/a', 'digest'),
                    ('disk_warning', 'https://hooks.example.com/a', 'dry-run'),
                    ('disk_warning', 'https://hooks.example.com/a', 'disabled')])
        r = self.rate()
        self.assertEqual((r['attempts'], r['success'], r['rate']), (2, 2, 1.0))

    def test_a_failed_delivery_and_a_refusal_still_count_as_attempts(self):
        self.lines([('device_offline', 'https://hooks.example.com/a', '200'),
                    ('device_offline', 'https://hooks.example.com/b', 'error'),
                    ('device_offline', 'https://hooks.example.com/c', '500'),
                    ('device_offline (email)', '', 'error')])
        r = self.rate()
        self.assertEqual((r['attempts'], r['success']), (3, 1))
        self.assertEqual(r['rate'], round(1 / 3, 3))

    def test_a_log_of_mail_and_digests_only_reads_as_no_deliveries(self):
        self.lines([('device_offline (email)', '', 'ok'), ('disk_warning', 'https://hooks.example.com/a', 'digest')])
        r = self.rate()
        self.assertEqual((r['attempts'], r['rate']), (0, None))

    def test_the_statuses_the_code_can_log_are_all_placed(self):
        """The population: every literal status of a _log_webhook call is a delivery result, a refusal to deliver or a held delivery; one that is none of them would be a new kind of line."""
        import ast
        statuses = set()
        for path in sorted((ROOT / 'server' / 'cgi-bin').glob('*.py')):
            src = path.read_text(encoding='utf-8')
            if '_log_webhook' not in src:
                continue
            for node in ast.walk(ast.parse(src)):
                if isinstance(node, ast.Call) and getattr(node.func, 'id', getattr(node.func, 'attr', '')) == '_log_webhook' and len(node.args) >= 3 \
                        and isinstance(node.args[2], ast.Constant):
                    statuses.add(node.args[2].value)
        self.assertEqual(statuses, {'error', 'digest', 'dry-run', 'disabled', 'suppressed', 'filtered'})


class _Net:
    """The opener the dispatcher asks for. `answers[host]` is 'ok' (200), 'refuse' or an HTTP code; every request is kept."""

    def __init__(self):
        self.answers = {}
        self.requests = []
        self.sent = []          # (url, body bytes, headers) of every request

    def opener(self, *_a, **_k):
        return self

    def open(self, req, timeout=10):
        import io
        import urllib.error
        host = req.full_url.split('/')[2]
        self.requests.append(req.full_url)
        self.sent.append((req.full_url, req.data, dict(req.header_items())))
        how = self.answers.get(host, 'ok')
        if how == 'refuse':
            raise urllib.error.URLError('[Errno 111] Connection refused')
        if str(how).isdigit():
            raise urllib.error.HTTPError(req.full_url, int(how), 'Server Error', {}, io.BytesIO(b''))

        class _Resp:
            status = 200

            def read(self, *_):
                return b'{}'
        return _Resp()


def _entry(i, host, priority=4, **dest_extra):
    dest = dict({'id': 'wh_%s' % i, 'name': 'Hook %s' % i, 'url': 'https://%s/hook' % host, 'format': 'generic', 'enabled': True}, **dest_extra)
    return {'id': 'dlq_%s' % i, 'ts': int(time.time()) - 60, 'event': 'device_offline', 'url': 'https://%s' % host, 'dest': dest, 'payload': {'device_id': 'd1', 'name': 'web01'},
            'message': 'web01 is offline', 'title': 'RemotePower: device offline', 'priority': priority, 'error': 'HTTP 500: Server Error', 'attempts': 1}


class TestARetryFromTheDeadLetterQueueReportsWhatHappened(RequestCase):

    def setUp(self):
        super().setUp()
        self.net = _Net()
        self.api._ssrf_safe_opener = self.net.opener
        self.put(devices={'d1': {'id': 'd1', 'name': 'web01', 'os': 'Debian 12', 'last_seen': int(time.time())}})

    def park(self, *entries):
        self.api.save(self.api.WEBHOOK_DLQ_FILE, {'entries': list(entries)})
        self.api._LOAD_CACHE.clear()

    def queue(self):
        self.api._LOAD_CACHE.clear()
        return (self.api.load(self.api.WEBHOOK_DLQ_FILE) or {}).get('entries') or []

    def retry(self, **body):
        status, data = self.request('/api/webhook/dlq/retry', 'POST', body=body)
        self.assertEqual(status, 200, data)
        return data

    def test_a_receiver_that_still_refuses_keeps_the_entry_and_counts_the_try(self):
        self.net.answers['down.example.org'] = 'refuse'
        self.park(_entry(1, 'down.example.org'))
        data = self.retry(id='dlq_1')
        self.assertEqual((data['retried'], data['succeeded'], data['remaining']), (1, 0, 1))
        q = self.queue()
        self.assertEqual([(e['id'], e['attempts']) for e in q], [('dlq_1', 2)], 'one entry, the same one, with its tries counted: no second copy is parked')
        self.assertEqual(len(self.net.requests), 1)

    def test_a_receiver_that_answers_an_error_keeps_the_entry(self):
        self.net.answers['down.example.org'] = '503'
        self.park(_entry(1, 'down.example.org'))
        data = self.retry(id='dlq_1')
        self.assertEqual((data['succeeded'], data['remaining']), (0, 1))
        self.assertEqual([(e['id'], e['attempts']) for e in self.queue()], [('dlq_1', 2)])

    def test_a_receiver_that_takes_it_removes_the_entry(self):
        self.park(_entry(1, 'up.example.org'))
        data = self.retry(id='dlq_1')
        self.assertEqual((data['retried'], data['succeeded'], data['remaining']), (1, 1, 0))
        self.assertEqual(self.queue(), [])
        self.assertEqual(len(self.net.requests), 1)

    def test_retry_all_keeps_what_failed_and_removes_what_got_through(self):
        self.net.answers['down.example.org'] = 'refuse'
        self.park(_entry(1, 'up.example.org'), _entry(2, 'down.example.org'), _entry(3, 'up.example.org'))
        data = self.retry(all=True)
        self.assertEqual((data['retried'], data['succeeded'], data['remaining']), (3, 2, 1))
        self.assertEqual([(e['id'], e['attempts']) for e in self.queue()], [('dlq_2', 2)])

    def test_an_address_the_server_refuses_to_send_to_is_not_a_success(self):
        self.park(_entry(1, '169.254.169.254'))
        data = self.retry(id='dlq_1')
        self.assertEqual((data['succeeded'], data['remaining']), (0, 1))
        self.assertEqual(self.net.requests, [], 'nothing was sent')
        self.assertEqual([(e['id'], e['attempts']) for e in self.queue()], [('dlq_1', 2)])

    def test_a_destination_that_now_holds_the_event_back_is_not_a_success(self):
        self.park(_entry(1, 'up.example.org', priority=4, min_priority=5))
        data = self.retry(id='dlq_1')
        self.assertEqual((data['succeeded'], data['remaining']), (0, 1))
        self.assertEqual(self.net.requests, [])
        self.assertEqual([e['attempts'] for e in self.queue()], [2])

    def test_a_destination_missing_its_token_is_not_a_success(self):
        e = _entry(1, 'up.example.org')
        e['dest'].update(format='pushover')
        self.park(e)
        data = self.retry(id='dlq_1')
        self.assertEqual((data['succeeded'], data['remaining']), (0, 1))
        self.assertEqual(self.net.requests, [])

    def test_the_function_answers_what_the_page_toasts(self):
        self.net.answers['down.example.org'] = 'refuse'
        self.assertFalse(self.api._dlq_retry_entry(_entry(1, 'down.example.org')))
        self.assertTrue(self.api._dlq_retry_entry(_entry(2, 'up.example.org')))
        self.assertEqual(self.queue(), [], 'a retry made outside the handler parks nothing either')


class TestATicketDestinationOpensATicketOnAcknowledgeAndOnlyThen(RequestCase):
    """The editor says a Jira, ServiceNow or Zendesk destination "opens a ticket when an alert is acknowledged" and the guide says it fires on alert ACK. The live fan-out
    sent them every event that passed their filters as well, with no ack-only mode: a stock setup opened a ticket for every offline host."""
    FAKE_FIRE = False

    def setUp(self):
        super().setUp()
        self.net = _Net()
        self.api._ssrf_safe_opener = self.net.opener
        self.jira = {'id': 'wh_j', 'name': 'Jira', 'url': 'https://acme.example.org/rest/api/2/issue', 'format': 'jira', 'itsm_user': 'ops@example.org', 'itsm_secret': 'tok',
                     'jira_project': 'OPS', 'enabled': True}
        self.chat = {'id': 'wh_c', 'name': 'Chat', 'url': 'https://chat.example.org/hook', 'format': 'generic', 'enabled': True}
        self.payload = {'device_id': 'd1', 'name': 'web01', 'device_name': 'web01'}
        self.alert = {'id': 'al1', 'alertid': 'alertid_000001', 'event': 'device_offline', 'severity': 'high', 'title': 'Host offline', 'device_id': 'd1', 'device_name': 'web01',
                      'ts': int(time.time()), 'acknowledged_at': int(time.time()), 'payload': {}}

    def hosts_hit(self):
        return sorted({u.split('/')[2] for u, *_ in self.net.sent})

    def live(self, *dests, **kw):
        self.put(webhook_urls=list(dests))
        self.net.sent.clear()
        self.net.requests.clear()
        self.api._send_webhook_to_url('device_offline', dict(self.payload), 'web01 is offline', self.api.load(self.api.CONFIG_FILE), **kw)

    def ack(self, *dests):
        self.put(webhook_urls=list(dests))
        self.net.sent.clear()
        self.net.requests.clear()
        self.api._fire_ack_webhooks(dict(self.alert), 'alice')

    def test_a_live_event_does_not_open_a_ticket(self):
        for fmt, extra in (('jira', {}), ('servicenow', {}), ('zendesk', {})):
            dest = dict(self.jira, format=fmt, **extra)
            self.live(dest, self.chat)
            self.assertEqual(self.hosts_hit(), ['chat.example.org'], fmt)

    def test_a_live_event_with_only_a_ticket_destination_sends_nothing(self):
        self.live(dict(self.jira, on_ack=True))
        self.assertEqual(self.net.sent, [])

    def test_an_escalation_tier_that_names_the_ticket_destination_reaches_it(self):
        self.live(self.jira, self.chat, only_dest_ids=['wh_j'])
        self.assertEqual(self.hosts_hit(), ['acme.example.org'])

    def test_send_test_still_reaches_a_ticket_destination(self):
        self.put(webhook_urls=[self.jira])
        status, data = self.request('/api/webhook/test', 'POST', body={'id': 'wh_j'})
        self.assertEqual(status, 200, data)
        self.assertTrue(data['delivered'], data)
        self.assertEqual(self.hosts_hit(), ['acme.example.org'])

    def test_an_acknowledge_opens_a_ticket_with_or_without_the_tick(self):
        for on_ack in (True, False):
            self.ack(dict(self.jira, on_ack=on_ack))
            self.assertEqual(self.hosts_hit(), ['acme.example.org'], 'on_ack=%s' % on_ack)

    def test_an_acknowledge_still_fires_a_generic_destination_only_when_it_is_ticked(self):
        self.ack(self.chat)
        self.assertEqual(self.net.sent, [])
        self.ack(dict(self.chat, on_ack=True))
        self.assertEqual(self.hosts_hit(), ['chat.example.org'])

    def test_the_page_has_no_ack_box_for_a_ticket_format_and_says_when_the_ticket_is_opened(self):
        js = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
        self.assertIn("${isItsm ? '' : `<label class=\"isl-731\" title=\"Also POST the full alert", js)
        self.assertNotIn('(enable "Also fire on alert ACK" below)', js)
        sentence = "Opens a ticket when an alert is acknowledged, and only then: this destination does not receive the live events. The new ticket's link is shown on the alert. Basic auth over HTTPS."
        self.assertIn(sentence, js)
        i18n = (ROOT / 'server' / 'html' / 'static' / 'js' / 'i18n.js').read_text(encoding='utf-8')
        line = next(ln for ln in i18n.splitlines() if ln.lstrip().startswith('"Opens a ticket when an alert is acknowledged, and only then:'))
        for lang in ('zh', 'hi', 'es', 'ar', 'de', 'fr'):
            self.assertIn('"%s":' % lang, line, lang)


class TestARecoveryMeetsTheIncidentItCloses(RequestCase):
    """PagerDuty's dedup_key and Opsgenie's alias were built from the CURRENT event name: a host that went offline opened `remotepower-device_offline-<id>` and the same host coming
    back sent `resolve` for `remotepower-device_online-<id>`, an incident nobody had opened. At Opsgenie a recovery created a second alert. A recovery names the failure it resolves."""
    FAKE_FIRE = False

    def setUp(self):
        super().setUp()
        self.net = _Net()
        self.api._ssrf_safe_opener = self.net.opener
        self.pd = {'id': 'pd', 'name': 'Pager', 'url': 'https://events.pagerduty.com/v2/enqueue', 'format': 'pagerduty', 'token': 'rk-123', 'enabled': True}
        self.og = {'id': 'og', 'name': 'Genie', 'url': 'https://api.opsgenie.com/v2/alerts', 'format': 'opsgenie', 'token': 'gk-123', 'enabled': True}
        self.payload = {'device_id': 'd1', 'name': 'web01', 'device_name': 'web01'}

    def send(self, dest, event):
        self.api._dispatch_one_webhook(event, dest, dict(self.payload), 'web01 ' + event, self.api._webhook_title(event), self.api._webhook_priority(event))
        return self.net.sent[-1]

    def test_a_host_back_online_resolves_the_incident_that_going_offline_opened(self):
        trigger = json.loads(self.send(self.pd, 'device_offline')[1])
        resolve = json.loads(self.send(self.pd, 'device_online')[1])
        self.assertEqual((trigger['event_action'], resolve['event_action']), ('trigger', 'resolve'))
        self.assertEqual(trigger['dedup_key'], 'remotepower-device_offline-d1')
        self.assertEqual(resolve['dedup_key'], trigger['dedup_key'])

    def test_every_recover_event_of_the_registry_names_the_failure_it_resolves(self):
        recover = self.api._ALERT_RECOVER
        self.assertGreater(len(recover), 40)                                       # the population is not empty
        for rec, fired in sorted(recover.items()):
            a = json.loads(self.api._build_pagerduty_body(fired, 't', 'm', 4, self.pd, self.payload)[0])['dedup_key']
            b = json.loads(self.api._build_pagerduty_body(rec, 't', 'm', 4, self.pd, self.payload)[0])['dedup_key']
            self.assertEqual(b, a, '%s does not meet the incident of %s' % (rec, fired))
            self.assertEqual(self.api.notify_mod._incident_key(fired, self.payload), a)

    def test_an_event_that_is_not_a_recovery_keeps_its_own_key(self):
        self.assertEqual(self.api.notify_mod._incident_key('disk_critical', {'device_id': 'd9'}), 'remotepower-disk_critical-d9')
        self.assertEqual(self.api.notify_mod._incident_key('server_upgraded', {}), 'remotepower-server_upgraded-')

    def test_opsgenie_closes_the_alert_the_failure_opened(self):
        create_url, create_body, create_headers = self.send(self.og, 'device_offline')
        close_url, close_body, close_headers = self.send(self.og, 'device_online')
        alias = json.loads(create_body)['alias']
        self.assertEqual(alias, 'remotepower-device_offline-d1')
        self.assertEqual(create_url, 'https://api.opsgenie.com/v2/alerts')
        self.assertEqual(close_url, 'https://api.opsgenie.com/v2/alerts/' + alias + '/close?identifierType=alias')
        closing = json.loads(close_body)
        self.assertNotIn('alias', closing)
        self.assertNotIn('message', closing)
        self.assertEqual(closing['source'], 'RemotePower')
        self.assertEqual(close_headers.get('Authorization'), 'GenieKey gk-123')

    def test_the_eu_endpoint_and_a_trailing_slash_close_the_same_way(self):
        for url in ('https://api.eu.opsgenie.com/v2/alerts', 'https://api.eu.opsgenie.com/v2/alerts/'):
            dest = dict(self.og, url=url)
            close_url = self.send(dest, 'device_online')[0]
            self.assertEqual(close_url, 'https://api.eu.opsgenie.com/v2/alerts/remotepower-device_offline-d1/close?identifierType=alias')

    def test_an_alias_with_characters_that_are_not_a_path_segment_is_quoted(self):
        url = self.api.notify_mod.opsgenie_close_url('https://api.opsgenie.com/v2/alerts', 'device_online', {'device_id': 'a/b c?d'})
        self.assertEqual(url, 'https://api.opsgenie.com/v2/alerts/remotepower-device_offline-a%2Fb%20c%3Fd/close?identifierType=alias')

    def test_a_compound_recovery_closes_the_first_failure_it_names(self):
        spec = self.api.EVENT_REGISTRY['metric_recovered']
        self.assertGreater(len(spec['resolves']), 1)
        key = self.api.notify_mod._incident_key('metric_recovered', {'device_id': 'd1'})
        self.assertEqual(key, 'remotepower-%s-d1' % spec['resolves'][0])


class TestAnEmailIsNotHeldByTheWebhookSwitch(RequestCase):
    """Each event has an Email switch and a Webhook switch in Settings, and a kind has a Webhook column in the routing table. The e-mail channel has its own switch
    (`is_email_event_enabled` says it is independent), but both webhook gates returned from fire_webhook before the e-mail channel ran: "e-mail on, webhook off" sent nothing."""
    FAKE_FIRE = False
    EVENT = 'device_offline'

    def setUp(self):
        super().setUp()
        self.net = _Net()
        self.api._ssrf_safe_opener = self.net.opener
        self.mails = []
        self.api._send_event_email = lambda ev, payload, message, cfg, server_name: self.mails.append(ev)
        self.api.in_maintenance = lambda *a, **k: None
        self.api._upstream_down = lambda *a, **k: None
        self.hosts = {'d1': {'id': 'd1', 'name': 'web01', 'os': 'Debian 12', 'last_seen': int(time.time()), 'monitored': True}}

    def config(self, webhook=True, email=True, routing_webhook=True, **extra):
        kind = self.api.EVENT_KIND_MAP[self.EVENT]
        routing = {k: {c: True for c in self.api.CHANNELS} for k, *_ in self.api.CHANNEL_KINDS}
        routing[kind]['webhook'] = routing_webhook
        self.put(devices=self.hosts, smtp_enabled=True, smtp_recipients='ops@example.com', email_events={self.EVENT: email}, webhook_events={self.EVENT: webhook},
                 channel_routing=routing, webhook_urls=[{'id': 'wh_1', 'name': 'Hook', 'url': 'https://up.example.org/hook', 'format': 'generic', 'enabled': True}], **extra)

    def fire(self):
        self.net.requests.clear()
        self.mails.clear()
        self.api.fire_webhook(self.EVENT, {'device_id': 'd1', 'name': 'web01'})
        return len(self.net.requests), len(self.mails)

    def test_email_on_and_the_webhook_switch_off_sends_the_email_and_no_webhook(self):
        self.config(webhook=False, email=True)
        self.assertEqual(self.fire(), (0, 1))

    def test_email_on_and_the_routing_webhook_column_off_sends_the_email_and_no_webhook(self):
        self.config(webhook=True, email=True, routing_webhook=False)
        self.assertEqual(self.fire(), (0, 1))

    def test_both_switches_on_send_both(self):
        self.config()
        self.assertEqual(self.fire(), (1, 1))

    def test_the_email_switch_off_sends_the_webhook_only(self):
        self.config(webhook=True, email=False)
        self.assertEqual(self.fire(), (1, 0))

    def test_both_off_sends_nothing_and_the_log_says_the_webhook_was_disabled(self):
        self.config(webhook=False, email=False)
        self.assertEqual(self.fire(), (0, 0))
        self.api._LOAD_CACHE.clear()
        lines = (self.api.load(self.api.WEBHOOK_LOG_FILE) or {}).get('entries') or []
        self.assertEqual([(e['event'], e['status']) for e in lines], [(self.EVENT, 'disabled')])

    def test_the_gates_both_channels_share_still_hold_the_email(self):
        """The control: a maintenance window holds the e-mail as it holds the webhook."""
        self.config(webhook=False, email=True)
        self.api.in_maintenance = lambda *a, **k: {'reason': 'patch window'}
        self.assertEqual(self.fire(), (0, 0))

    def test_the_personal_subscriptions_stay_with_the_webhook_switch(self):
        """What the toggle held back before is held back still: a personal subscription is not an e-mail route of the installation."""
        calls = []
        self.api._deliver_user_notifications = lambda *a, **k: calls.append(1)
        self.config(webhook=False, email=True)
        self.fire()
        self.assertEqual(calls, [])
        self.config(webhook=True, email=True)
        self.fire()
        self.assertEqual(calls, [1])


class TestTheDryRunOfADestinationCanBeSet(RequestCase):
    """The dispatcher reads `dry_run` of a destination (log what would be sent, send nothing) and the settings save kept only the keys it listed, so only the global sandbox worked."""
    FAKE_FIRE = False

    def setUp(self):
        super().setUp()
        self.net = _Net()
        self.api._ssrf_safe_opener = self.net.opener

    def save(self, **extra):
        dest = dict({'id': 'wh_1', 'name': 'Hook', 'url': 'https://up.example.org/hook', 'format': 'generic', 'enabled': True}, **extra)
        status, data = self.request('/api/config', 'POST', body={'webhook_urls': [dest]})
        self.assertEqual(status, 200, data)
        self.api._LOAD_CACHE.clear()
        return (self.api.load(self.api.CONFIG_FILE).get('webhook_urls') or [{}])[0]

    def test_the_save_keeps_the_flag_and_the_list_returns_it(self):
        self.assertIs(self.save(dry_run=True).get('dry_run'), True)
        status, data = self.request('/api/config')
        self.assertEqual(status, 200, data)
        self.assertIs(data['webhook_urls'][0].get('dry_run'), True)

    def test_a_save_without_the_flag_clears_it(self):
        self.save(dry_run=True)
        self.assertNotIn('dry_run', self.save())

    def test_a_destination_in_dry_run_logs_and_sends_nothing_and_a_test_says_so(self):
        self.save(dry_run=True)
        self.api.fire_webhook('device_offline', {'device_id': 'd1', 'name': 'web01'})
        self.assertEqual(self.net.requests, [])
        lines = (self.api.load(self.api.WEBHOOK_LOG_FILE) or {}).get('entries') or []
        self.assertIn('dry-run', [e['status'] for e in lines])
        status, data = self.request('/api/webhook/test', 'POST', body={'id': 'wh_1'})
        self.assertFalse(data['delivered'])
        self.assertEqual(data['result']['status'], 'dry-run')

    def test_the_page_has_the_checkbox_and_its_text_is_translated(self):
        js = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
        self.assertIn('data-field="dry_run"', js)
        i18n = (ROOT / 'server' / 'html' / 'static' / 'js' / 'i18n.js').read_text(encoding='utf-8')
        for key in ('"(log each delivery, send nothing)": {', '"Dry run": {',
                    '"Log each delivery to this destination and send nothing, to check its filters before it goes live. Notification sandbox mode (Settings → Security) does the same for every destination.": {'):
            line = next(ln for ln in i18n.splitlines() if ln.lstrip().startswith(key))
            for lang in ('zh', 'hi', 'es', 'ar', 'de', 'fr'):
                self.assertIn('"%s":' % lang, line, (key, lang))


class TestAnEmailThatTheSandboxHeldBackIsLoggedAsSuch(RequestCase):
    """In notification sandbox mode send_email sends nothing and says dry_run. The event e-mail logged ok and counted the mail server as delivering, which cleared a failing streak."""
    FAKE_FIRE = False

    def setUp(self):
        super().setUp()
        self.put(smtp_enabled=True, smtp_host='mail.example.org', smtp_port=25, smtp_from='rp@example.org', smtp_tls='plain', smtp_recipients='ops@example.com',
                 email_events={'device_offline': True}, notifications_test_mode=True)
        self.noted = []
        self.api._note_email_delivery = lambda ok, error='': self.noted.append(ok)

    def lines(self):
        self.api._LOAD_CACHE.clear()
        return [(e['event'], e['status']) for e in (self.api.load(self.api.WEBHOOK_LOG_FILE) or {}).get('entries') or []]

    def test_the_event_email_is_a_dry_run_line_and_the_health_is_left_alone(self):
        cfg = self.api.load(self.api.CONFIG_FILE)
        self.api._send_event_email('device_offline', {'device_id': 'd1', 'name': 'web01'}, 'web01 is offline', cfg, 'RemotePower')
        self.assertEqual(self.lines(), [('device_offline (email)', 'dry-run')])
        self.assertEqual(self.noted, [], 'a mail that was not sent is not a delivery that got through')

    def test_without_the_sandbox_the_line_is_ok_and_the_health_is_noted(self):
        self.put(smtp_enabled=True, smtp_host='mail.example.org', smtp_port=25, smtp_from='rp@example.org', smtp_tls='plain', smtp_recipients='ops@example.com',
                 email_events={'device_offline': True})
        cfg = self.api.load(self.api.CONFIG_FILE)
        self.addCleanup(setattr, self.api.smtp_notifier, 'send_email', self.api.smtp_notifier.send_email)    # the module is shared by every test of the process
        self.api.smtp_notifier.send_email = lambda *a, **k: {'ok': True}
        self.api._send_event_email('device_offline', {'device_id': 'd1', 'name': 'web01'}, 'web01 is offline', cfg, 'RemotePower')
        self.assertEqual(self.lines(), [('device_offline (email)', 'ok')])
        self.assertEqual(self.noted, [True])


class TestSendTestSaysWhetherTheTestWasDelivered(RequestCase):
    FAKE_FIRE = False           # the fan-out of a test with no destination named goes through the real fire_webhook

    def setUp(self):
        super().setUp()
        self.net = _Net()
        self.api._ssrf_safe_opener = self.net.opener

    def store(self, *dests, **cfg):
        self.put(webhook_urls=[dict({'id': 'wh_1', 'name': 'Hook', 'url': 'https://up.example.org/hook', 'format': 'generic', 'enabled': True}, **d) for d in dests], **cfg)

    def test_a_destination_that_filters_by_severity_still_gets_the_test(self):
        for extra in ({'min_priority': 5}, {'min_priority': 4}, {'events': ['device_offline']}, {'min_priority': 5, 'events': ['cve_found']}):
            self.net.requests.clear()
            self.store(extra)
            status, data = self.request('/api/webhook/test', 'POST', body={'id': 'wh_1'})
            self.assertEqual(status, 200, data)
            self.assertTrue(data['delivered'], (extra, data))
            self.assertEqual(len(self.net.requests), 1, extra)
            self.assertEqual((data['result'] or {}).get('event'), 'test')
            self.assertEqual(str(data['result']['status']), '200')

    def test_a_destination_with_a_digest_window_gets_the_test_now(self):
        self.store({'digest_minutes': 60})
        status, data = self.request('/api/webhook/test', 'POST', body={'id': 'wh_1'})
        self.assertTrue(data['delivered'], data)
        self.assertEqual(len(self.net.requests), 1)

    def test_a_receiver_that_refuses_says_not_delivered_with_its_own_line(self):
        self.net.answers['up.example.org'] = 'refuse'
        # an older line is the last one of the log: the answer must not be that one
        self.api.save(self.api.WEBHOOK_LOG_FILE, {'entries': [{'ts': int(time.time()) - 3, 'event': 'device_offline', 'url': 'x', 'status': '200', 'detail': 'OK'}]})
        self.store({})
        status, data = self.request('/api/webhook/test', 'POST', body={'id': 'wh_1'})
        self.assertEqual(status, 200, data)
        self.assertFalse(data['delivered'])
        self.assertEqual((data['result']['event'], data['result']['status']), ('test', 'error'))

    def test_a_dry_run_is_not_delivered_and_the_line_says_so(self):
        for cfg, dest in (({}, {'dry_run': True}), ({'notifications_test_mode': True}, {})):
            self.net.requests.clear()
            self.store(dest, **cfg)
            status, data = self.request('/api/webhook/test', 'POST', body={'id': 'wh_1'})
            self.assertFalse(data['delivered'], (cfg, dest))
            self.assertEqual(data['result']['status'], 'dry-run')
            self.assertEqual(self.net.requests, [])

    def test_an_address_the_server_will_not_send_to_is_not_delivered(self):
        self.store({'url': 'https://169.254.169.254/hook'})
        status, data = self.request('/api/webhook/test', 'POST', body={'id': 'wh_1'})
        self.assertFalse(data['delivered'])
        self.assertIn('blocked', data['result']['detail'])
        self.assertEqual(self.net.requests, [])

    def test_the_fan_out_reports_the_same_way(self):
        self.store({}, webhook_events={'test': False})
        status, data = self.request('/api/webhook/test', 'POST', body={})
        self.assertEqual(status, 200, data)
        self.assertFalse(data['delivered'])
        self.assertEqual(data['result']['status'], 'disabled')
        self.assertEqual(self.net.requests, [])
        self.store({})
        status, data = self.request('/api/webhook/test', 'POST', body={})
        self.assertTrue(data['delivered'], data)
        self.assertEqual(len(self.net.requests), 1)

    def test_a_test_that_logged_nothing_does_not_answer_with_an_older_line(self):
        """Every destination is switched off and the event is disabled: nothing is sent and nothing is logged. The answer used to be the last line of the log, whatever it was."""
        self.api.save(self.api.WEBHOOK_LOG_FILE, {'entries': [{'ts': int(time.time()) - 3, 'event': 'device_offline', 'url': 'x', 'status': '200', 'detail': 'OK'}]})
        self.store({'enabled': False}, webhook_events={'test': False})
        status, data = self.request('/api/webhook/test', 'POST', body={})
        self.assertEqual(status, 200, data)
        self.assertEqual((data['delivered'], data['result']), (False, None))
        self.assertEqual(self.net.requests, [])

    def test_the_page_reads_the_answer_and_the_sentences_are_translated(self):
        js = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
        self.assertIn('r.delivered === false', js)
        self.assertIn("'Test not delivered: '", js)
        self.assertNotIn('Test fired to', js, 'the toast that said fired for a test that was held back')
        i18n = (ROOT / 'server' / 'html' / 'static' / 'js' / 'i18n.js').read_text(encoding='utf-8')
        for key in ('"Test delivered. The webhook log below shows what the receiver answered.": {', '"nothing was sent": {', '"Test not delivered: ": {'):
            line = next(ln for ln in i18n.splitlines() if ln.lstrip().startswith(key))
            for lang in ('zh', 'hi', 'es', 'ar', 'de', 'fr'):
                self.assertIn('"%s":' % lang, line, (key, lang))


if __name__ == '__main__':
    unittest.main()
