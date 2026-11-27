#!/usr/bin/env python3
"""A Hetzner DNS change that gets a web page back is refused, not counted as done (8.0.2).

dns.hetzner.com no longer serves the DNS API: a GET or POST answers 200 with the web page of the Hetzner Console, and a PUT or DELETE answers 301. The provider
checked the status code only, so `create_record` on a retired API returned as if the record existed. This module holds what the provider does now, with a client that
answers like the retired host (a page with `text/html`, a page with no content type, a redirect) and like the API did (JSON, and an empty 200 for a delete):

* create, update, delete and the two lists refuse a page with an error that says the API is retired, and a redirect with its status;
* a JSON answer and an empty 200 are still taken as done (the controls), so a working API is not refused.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("RP_DATA_DIR", tempfile.mkdtemp())
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "server" / "cgi-bin"))

import dns_zones as dz  # noqa: E402
from integrations import Resp  # noqa: E402

PAGE = "<!doctype html><html><head><title>Hetzner Console</title></head><body><div id=app></div></body></html>"


class _Client:
    def __init__(self, resp):
        self.resp = resp
        self.calls = []

    def request(self, method, path, headers=None, params=None, body=None):
        self.calls.append((method, path))
        return self.resp


def _provider(resp):
    return dz.Hetzner(_Client(resp), {"HETZNER_Token": "t"})


class TestARetiredApiIsRefused(unittest.TestCase):
    ARGS = ("zone9", "ex.com")
    REC = {"type": "A", "name": "www", "content": "192.0.2.1", "ttl": 0}

    def _each(self, resp):
        p = _provider(resp)
        return (
            ("create", lambda: p.create_record(*self.ARGS, self.REC)),
            ("update", lambda: p.update_record(*self.ARGS, "r1", self.REC)),
            ("delete", lambda: p.delete_record(*self.ARGS, "r1")),
        )

    def test_a_web_page_is_not_a_created_record(self):
        for ctype in ({"Content-Type": "text/html; charset=utf-8"}, {}):
            for name, call in self._each(Resp(200, PAGE, ctype)):
                with self.subTest(call=name, headers=ctype):
                    with self.assertRaises(dz.DNSError) as cm:
                        call()
                    self.assertIn("retired", str(cm.exception))
                    self.assertIn("Nothing was changed", str(cm.exception))

    def test_the_lists_refuse_a_page_too(self):
        p = _provider(Resp(200, PAGE, {"Content-Type": "text/html"}))
        for name, call in (("zones", p.list_zones), ("records", lambda: p.list_records("zone9", "ex.com"))):
            with self.subTest(call=name):
                with self.assertRaises(dz.DNSError) as cm:
                    call()
                self.assertIn("retired", str(cm.exception))

    def test_a_redirect_is_an_error_with_its_status(self):
        for name, call in self._each(Resp(301, "", {"Location": "https://console.hetzner.com/"})):
            with self.subTest(call=name):
                with self.assertRaises(dz.DNSError) as cm:
                    call()
                self.assertIn("301", str(cm.exception))


class TestAWorkingApiIsStillTaken(unittest.TestCase):
    def test_json_and_an_empty_200_are_done(self):
        p = _provider(Resp(200, '{"record": {"id": "r1"}}', {"Content-Type": "application/json"}))
        p.create_record("zone9", "ex.com", {"type": "A", "name": "www", "content": "192.0.2.1", "ttl": 0})
        p.update_record("zone9", "ex.com", "r1", {"type": "A", "name": "www", "content": "192.0.2.2", "ttl": 0})
        q = _provider(Resp(200, "", {}))
        q.delete_record("zone9", "ex.com", "r1")
        self.assertEqual([c[0] for c in p.client.calls], ["POST", "PUT"])
        self.assertEqual([c[0] for c in q.client.calls], ["DELETE"])

    def test_the_zone_list_reads_json(self):
        p = _provider(Resp(200, '{"zones": [{"id": "z1", "name": "ex.com"}]}', {"Content-Type": "application/json"}))
        self.assertEqual(p.list_zones(), [{"id": "z1", "name": "ex.com"}])


if __name__ == "__main__":
    unittest.main()
