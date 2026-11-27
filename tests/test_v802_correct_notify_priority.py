#!/usr/bin/env python3
"""8.0.2: the priority of an event reaches each push and paging service on the scale the events use.

Every event in the registry has a priority from 2 (low) to 5 (urgent), and 3 is what an event gets when it names none.
Two builders still read an older 0 to 2 scale. Pushover sent every real event at its normal priority, so a warning or a
critical alert never came through the user's quiet hours as the guide promises, and ntfy sent the two priority-2 notices
(the controller was upgraded, a flow export resumed) as urgent. The one producer that still passed a 0 to 2 value was the
notice that fires when an alert is acknowledged.

This module holds three things:
  * the scale itself, derived from the registry by importing it (a count taken by grep once missed a connector);
  * every builder that reads a priority, found from the syntax tree of notify.py, driven over the whole scale and checked
    to rank no lower event above a higher one, with the value each service receives written out;
  * the real send path (the dispatcher and the on-acknowledge fire) with a recording opener, so a builder nobody calls
    cannot pass.
"""
import ast
import importlib.util
import json
import os
import sys
import tempfile
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
_CGI = ROOT / "server" / "cgi-bin"
sys.path.insert(0, str(_CGI))
os.environ.setdefault("RP_DATA_DIR", tempfile.mkdtemp(prefix="rp-v802-prio-"))
_spec = importlib.util.spec_from_file_location("api_v802_prio", _CGI / "api.py")
api = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(api)
notify = sys.modules["notify"]

PUSHOVER = {"pushover_token": "apTEST", "pushover_user": "uTEST"}
PAGER = {"routing_key": "rk"}
OPS = {"api_key": "ak"}


def _scale():
    """The priorities the events really carry, from the registry. An event that names none is a 3."""
    return sorted({spec.get("priority", 3) for spec in api.EVENT_REGISTRY.values()})


def _pushover(p):
    body, _, _ = notify._build_pushover_body("device_offline", "T", "M", p, PUSHOVER)
    return int(urllib.parse.parse_qs(body.decode())["priority"][0])


def _ntfy(p):
    return int(notify._build_ntfy_body("device_offline", "T", "M", p)[1]["Priority"])


def _gotify(p):
    return json.loads(notify._build_gotify_body("device_offline", "T", "M", p)[0])["priority"]


def _apprise(p):
    return json.loads(notify._build_apprise_body("device_offline", "T", "M", p)[0])["type"]


def _pagerduty(p):
    body = notify._build_pagerduty_body("device_offline", "T", "M", p, PAGER, {})[0]
    return json.loads(body)["payload"]["severity"]


def _opsgenie(p):
    return json.loads(notify._build_opsgenie_body("device_offline", "T", "M", p, OPS, {})[0])["priority"]


def _generic(p):
    return json.loads(notify._build_generic_body("device_offline", "T", "M", p, {})[0])["priority"]


# builder name -> (what it sends for a priority, what each priority of the real scale must come out as, the order of the
# values the service has, lowest first, which the service's own ranking uses)
SERVICES = {
    "_build_pushover_body": (_pushover, {2: 0, 3: 0, 4: 1, 5: 1}, [0, 1]),
    "_build_ntfy_body": (_ntfy, {2: 2, 3: 3, 4: 4, 5: 5}, [1, 2, 3, 4, 5]),
    "_build_gotify_body": (_gotify, {2: 3, 3: 5, 4: 8, 5: 10}, [3, 5, 8, 10]),
    "_build_apprise_body": (_apprise, {2: "info", 3: "info", 4: "warning", 5: "failure"}, ["info", "warning", "failure"]),
    "_build_pagerduty_body": (_pagerduty, {2: "info", 3: "warning", 4: "error", 5: "critical"},
                              ["info", "warning", "error", "critical"]),
    "_build_opsgenie_body": (_opsgenie, {2: "P4", 3: "P3", 4: "P2", 5: "P1"}, ["P4", "P3", "P2", "P1"]),
    "_build_generic_body": (_generic, {2: 2, 3: 3, 4: 4, 5: 5}, [2, 3, 4, 5]),
}


class _Resp:
    status = 200

    def read(self, *_a):
        return b""


class _Opener:
    """Records the request the dispatcher would have sent."""

    def __init__(self):
        self.sent = []

    def open(self, req, timeout=None):
        self.sent.append(req)
        return _Resp()


class TestTheScale(unittest.TestCase):

    def test_the_events_use_two_to_five(self):
        # the maps below are written for exactly this scale: a registry that gains a 1 or a 6 needs a decision here
        self.assertEqual(_scale(), [2, 3, 4, 5])

    def test_the_default_event_is_normal_and_a_few_are_low(self):
        counts = {}
        for spec in api.EVENT_REGISTRY.values():
            counts[spec.get("priority", 3)] = counts.get(spec.get("priority", 3), 0) + 1
        self.assertGreater(counts[3], counts[4] + counts[5])
        self.assertTrue(0 < counts[2] < 10, counts)
        self.assertEqual(api._webhook_priority("an_event_that_is_not_in_the_registry"), 3)


class TestEveryBuilderThatReadsAPriority(unittest.TestCase):

    def test_the_population_is_every_builder_with_a_priority_parameter(self):
        tree = ast.parse((_CGI / "notify.py").read_text())
        found = {n.name for n in tree.body
                 if isinstance(n, ast.FunctionDef) and n.name.startswith("_build_") and n.name.endswith("_body")
                 and "priority" in [a.arg for a in n.args.args]}
        self.assertEqual(found, set(SERVICES), "a builder that reads a priority needs its row in SERVICES")
        # the other builders read none: a ratio to print when the sweep is read (7 read it, the rest do not)
        every = {n.name for n in tree.body if isinstance(n, ast.FunctionDef)
                 and n.name.startswith("_build_") and n.name.endswith("_body")}
        self.assertTrue(set(SERVICES) < every)

    def test_each_service_gets_the_value_written_for_it(self):
        for name, (send, expect, _order) in SERVICES.items():
            for p, want in expect.items():
                with self.subTest(builder=name, priority=p):
                    self.assertEqual(send(p), want)

    def test_a_higher_priority_never_ranks_lower_and_urgent_outranks_low(self):
        for name, (send, _expect, order) in SERVICES.items():
            ranks = [order.index(send(p)) for p in _scale()]
            with self.subTest(builder=name):
                self.assertEqual(ranks, sorted(ranks), ranks)
                self.assertGreater(ranks[-1], ranks[0], ranks)

    def test_a_low_event_is_never_above_a_normal_one(self):
        for name, (send, _expect, order) in SERVICES.items():
            with self.subTest(builder=name):
                self.assertLessEqual(order.index(send(2)), order.index(send(3)))


class TestPushover(unittest.TestCase):

    def test_urgent_and_high_come_through_quiet_hours_and_the_rest_do_not(self):
        self.assertEqual([_pushover(p) for p in (5, 4, 3, 2)], [1, 1, 0, 0])

    def test_priority_two_of_pushover_is_never_sent(self):
        # the emergency tier needs retry and expire and pages without end until somebody acknowledges it
        for p in list(range(-5, 60)) + [None, "5", "high", True, False, 4.5, 99999999999999999999]:
            with self.subTest(priority=p):
                self.assertIn(_pushover(p), (0, 1))

    def test_junk_is_normal(self):
        for junk in (None, "5", True, 4.5):
            self.assertEqual(_pushover(junk), 0, junk)

    def test_the_form_carries_no_retry_or_expire(self):
        body, _, ctype = notify._build_pushover_body("metric_critical", "T", "M", 5, PUSHOVER)
        form = urllib.parse.parse_qs(body.decode())
        self.assertEqual(ctype, "application/x-www-form-urlencoded")
        self.assertNotIn("retry", form)
        self.assertNotIn("expire", form)


class TestNtfy(unittest.TestCase):

    def test_the_two_notices_of_priority_two_are_low_and_not_urgent(self):
        notices = [ev for ev, spec in api.EVENT_REGISTRY.items() if spec.get("priority") == 2]
        self.assertEqual(sorted(notices), ["flow_export_resumed", "server_upgraded"])
        for ev in notices:
            self.assertEqual(_ntfy(api._webhook_priority(ev)), 2, ev)

    def test_junk_is_the_default(self):
        for junk in (None, "5", 99, -1, 0, 1, True, 4.5):
            self.assertEqual(_ntfy(junk), 3, junk)


class TestTheRealSendPath(unittest.TestCase):
    """The dispatcher with a recording opener, driven from the registry's own events."""

    def setUp(self):
        api.save(api.CONFIG_FILE, {"webhook_block_local": False})
        api._LOAD_CACHE.clear()
        self.opener = _Opener()
        patch = mock.patch.object(api, "_ssrf_safe_opener", return_value=self.opener)
        patch.start()
        self.addCleanup(patch.stop)

    def one_event_of(self, priority):
        for ev in api.EVENT_REGISTRY:
            if api._webhook_priority(ev) == priority:
                return ev
        self.fail(f"no event has priority {priority}")

    def send(self, dest, event):
        self.opener.sent.clear()
        api._dispatch_one_webhook(event, dest, {"name": "web1"}, "web1 is down", "Host down",
                                  api._webhook_priority(event))
        self.assertEqual(len(self.opener.sent), 1)
        return self.opener.sent[0]

    def test_pushover_gets_one_for_a_critical_event_and_zero_for_a_normal_one(self):
        dest = {"id": "p1", "url": "https://api.pushover.net/1/messages.json", "format": "pushover", "enabled": True,
                **PUSHOVER}
        got = {}
        for p in _scale():
            req = self.send(dest, self.one_event_of(p))
            got[p] = urllib.parse.parse_qs(req.data.decode())["priority"][0]
        self.assertEqual(got, {2: "0", 3: "0", 4: "1", 5: "1"})

    def test_ntfy_gets_the_events_priority_as_it_is(self):
        dest = {"id": "n1", "url": "https://ntfy.example.com/alerts", "format": "ntfy", "enabled": True}
        got = {p: self.send(dest, self.one_event_of(p)).get_header("Priority") for p in _scale()}
        self.assertEqual(got, {2: "2", 3: "3", 4: "4", 5: "5"})

    def test_the_two_real_notices_reach_ntfy_low_through_the_dispatcher(self):
        dest = {"id": "n1", "url": "https://ntfy.example.com/alerts", "format": "ntfy", "enabled": True}
        for ev in ("server_upgraded", "flow_export_resumed"):
            self.assertEqual(self.send(dest, ev).get_header("Priority"), "2", ev)

    def test_an_acknowledged_alert_is_a_low_notice_on_every_service(self):
        # the notice that fires on acknowledge used to pass 1, a value of the old scale: ntfy showed it as high and
        # Pushover as high priority, which comes through quiet hours
        api.save(api.CONFIG_FILE, {"webhook_block_local": False, "webhook_urls": [
            {"id": "n1", "url": "https://ntfy.example.com/alerts", "format": "ntfy", "enabled": True, "on_ack": True},
            {"id": "p1", "url": "https://api.pushover.net/1/messages.json", "format": "pushover", "enabled": True,
             "on_ack": True, **PUSHOVER},
        ]})
        api._LOAD_CACHE.clear()
        self.opener.sent.clear()
        api._fire_ack_webhooks({"id": "a1", "alertid": "alertid_000001", "event": "device_offline", "severity": "high",
                                "title": "web1 offline", "device_id": "d1", "device_name": "web1", "ts": 1,
                                "payload": {}}, "alice")
        by_host = {urllib.parse.urlparse(r.full_url).hostname: r for r in self.opener.sent}
        self.assertEqual(set(by_host), {"ntfy.example.com", "api.pushover.net"})
        self.assertEqual(by_host["ntfy.example.com"].get_header("Priority"), "2")
        self.assertEqual(urllib.parse.parse_qs(by_host["api.pushover.net"].data.decode())["priority"], ["0"])


class TestTheGuide(unittest.TestCase):

    def test_the_guide_says_what_pushover_receives(self):
        doc = (ROOT / "docs" / "webhooks.md").read_text()
        section = doc[doc.index("## Pushover specifics"):]
        section = section[:section.index("\n## ", 5)]
        self.assertRegex(section, r"(?i)quiet hours")
        for needle in ("| 5 (urgent) | 1 |", "| 4 (high) | 1 |", "| 3 (normal) | 0 |", "| 2 (low) | 0 |"):
            self.assertIn(needle, section)
        self.assertNotIn("normal priority** (0)", section)

    def test_the_guide_says_what_ntfy_receives(self):
        doc = (ROOT / "docs" / "webhooks.md").read_text()
        row = [ln for ln in doc.splitlines() if ln.startswith("| `ntfy` |")]
        self.assertEqual(len(row), 1)
        self.assertIn("2, 3, 4 and 5", row[0])


if __name__ == "__main__":
    unittest.main()
