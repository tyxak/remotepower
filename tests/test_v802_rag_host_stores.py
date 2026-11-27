#!/usr/bin/env python3
"""The AI's host chunks are built from the stores of the host, looked up by the host's key (8.0.2, data binding).

`_rag_build_corpus` names a host as `record['id'] or record['name']`. A stored host record has no id of its own (the id is the key of the host store), so the corpus
names a host by its name, and six per-host stores (CVE findings, containers, SNMP, open alerts, watched services, certificate files) were looked up by that name. They are
all filed under the host's key, so for a host whose id is not its name, which is every enrolled host, none of the six reached the AI: "which hosts have a critical CVE" and
"what runs on web01" were answered from a chunk that held the summary and nothing else. The tests of those facets seeded the host with an `id` in the record, which no
producer writes, and passed.

The CVE findings go to the model as the CVE page and the advisory read them: the findings the operator accepted are left out, and each finding says whether CISA lists it as
exploited (`kev`) and how likely the exploit is (`epss`). The store carries neither, and the CVE advisors are told to rank by both.

The hosts are the shape the producer writes: keyed by the device id, no `id` in the record.
"""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault("RP_DATA_DIR", tempfile.mkdtemp(prefix="rp-ragstores-"))

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
for _p in (str(_ROOT / "server" / "cgi-bin"), str(_HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import rag_index  # noqa: E402

import api  # noqa: E402

CFG = {"rag": {"sources": {"live_state": True}}}
KEV_CVE, ACCEPTED_CVE, PLAIN_CVE = "CVE-2024-3094", "CVE-2023-0001", "CVE-2022-7777"


def host(name, os_text="Ubuntu 22.04", si=None):
    now = int(time.time())
    return {"name": name, "hostname": name, "os": os_text, "token": "t", "last_seen": now, "enrolled": now, "tags": [], "group": "", "sysinfo": si or {}, "agentless": False}


class _Stores(unittest.TestCase):
    def setUp(self):
        now = int(time.time())
        api.save(api.DEVICES_FILE, {"k9fq3x": host("web01"), "m2zp8d": host("db01", "Windows 10 (Build 19045)")})
        api.save(api.CVE_FINDINGS_FILE, {
            "k9fq3x": {"findings": [
                {"vuln_id": KEV_CVE, "severity": "medium", "package": "xz-utils", "installed_version": "5.6.0", "fixed_version": "5.6.2", "aliases": []},
                {"vuln_id": ACCEPTED_CVE, "severity": "critical", "package": "libold", "installed_version": "1", "fixed_version": "2", "aliases": []},
                {"vuln_id": PLAIN_CVE, "severity": "high", "package": "openssl", "installed_version": "3.0", "fixed_version": "3.1", "aliases": []},
            ], "scanned_at": now}})
        api.save(api.KEV_EPSS_FILE, {"kev": [KEV_CVE], "epss": {KEV_CVE: 0.97, PLAIN_CVE: 0.02}, "fetched_at": now})
        api.save(api.CVE_IGNORE_FILE, {ACCEPTED_CVE: {"scope": "global", "reason": "air gapped", "actor": "alice", "ts": now}})
        api.save(api.CONTAINERS_FILE, {"k9fq3x": {"items": [{"name": "redis", "image": "redis", "tag": "7", "status": "Up 3 days", "runtime": "docker"}],
                                                   "df": {"images": {"total": 4, "size": 1_000_000_000, "reclaimable": 400_000_000}}}})
        api.save(api.SERVICES_FILE, {"k9fq3x": {"services": [{"unit": "nginx.service", "active": "failed", "sub": "failed"}]}})
        api.save(api.SNMP_DATA_FILE, {"k9fq3x": {"sys_name": "web01-snmp", "uptime_ticks": 1234}})
        api.save(api.HARDWARE_FILE, {"k9fq3x": {"cert_files": [{"path": "/etc/ssl/site.pem", "expires_in_days": 6, "subject": "example.com"}]}})
        api.save(api.ALERTS_FILE, {"alerts": [{"alertid": "a1", "event": "service_down", "severity": "high", "title": "nginx is down", "device_id": "k9fq3x",
                                                "device_name": "web01", "ts": now}]})
        api.save(api.PACKAGES_FILE, {"k9fq3x": {"os_id": "ubuntu", "version_id": "22.04", "packages": []}})
        api._LOAD_CACHE.clear()

    def corpus(self):
        docs = api._rag_build_corpus(CFG)
        return {d["id"]: d for d in docs}


class TestEveryHostStoreReachesTheHostsChunk(_Stores):

    def test_a_record_with_no_id_of_its_own_is_the_shape_under_test(self):
        for dev in api.load(api.DEVICES_FILE).values():
            self.assertNotIn("id", dev)

    def test_the_six_stores_each_make_their_chunk(self):
        docs = self.corpus()
        for facet in ("cves", "containers", "snmp", "open_alerts", "services", "cert_expiry", "docker_disk"):
            with self.subTest(facet=facet):
                self.assertIn(f"live/web01#{facet}", docs, sorted(i for i in docs if i.startswith("live/web01")))
        self.assertIn("nginx.service", docs["live/web01#services"]["text"])
        self.assertIn("nginx is down", docs["live/web01#open_alerts"]["text"])
        self.assertIn("/etc/ssl/site.pem", docs["live/web01#cert_expiry"]["text"])
        self.assertIn("redis", docs["live/web01#containers"]["text"])
        self.assertIn("web01-snmp", docs["live/web01#snmp"]["text"])

    def test_a_host_with_nothing_filed_under_its_key_gets_the_summary_only(self):
        docs = self.corpus()
        # db01 runs a release of Windows that has ended, which the corpus tells; nothing else is filed under its key
        self.assertEqual(sorted(i for i in docs if i.startswith("live/db01")), ["live/db01#os_lifecycle", "live/db01#summary"])

    def test_a_supported_release_has_no_lifecycle_chunk(self):
        self.assertNotIn("live/web01#os_lifecycle", self.corpus())

    def test_the_lifecycle_of_the_operating_system_is_told_for_a_release_that_has_ended(self):
        """A Windows host from its build (windows_host.lifecycle), a Linux host from the os-release hint of its package list."""
        docs = self.corpus()
        self.assertIn("Windows 10 22H2 reached end of life on 2025-10-14", docs["live/db01#os_lifecycle"]["text"])
        api.save(api.DEVICES_FILE, {"k9fq3x": host("web01", "Ubuntu 18.04")})
        api.save(api.PACKAGES_FILE, {"k9fq3x": {"os_id": "ubuntu", "version_id": "18.04", "packages": []}})
        api._LOAD_CACHE.clear()
        self.assertIn("Ubuntu 18.04 reached end of life on 2023-05-31", self.corpus()["live/web01#os_lifecycle"]["text"])

    def test_the_chunks_name_the_host_as_the_corpus_always_has(self):
        docs = self.corpus()
        self.assertEqual(docs["live/web01#cves"]["device"], "web01")

    def test_a_record_that_does_carry_an_id_is_read_as_before(self):
        devices = api.load(api.DEVICES_FILE)
        devices["k9fq3x"]["id"] = "k9fq3x"
        api.save(api.DEVICES_FILE, devices)
        api._LOAD_CACHE.clear()
        docs = self.corpus()
        self.assertIn("live/k9fq3x#cves", docs)
        self.assertIn("live/k9fq3x#open_alerts", docs)


class TestTheCveFindingsAreTheOnesThePageAndTheAdvisoryRead(_Stores):

    def test_what_the_operator_accepted_is_left_out(self):
        docs = self.corpus()
        self.assertNotIn(ACCEPTED_CVE, docs["live/web01#cves"]["text"])
        self.assertNotIn(ACCEPTED_CVE, docs["live/_fleet#cves"]["text"])
        self.assertIn(PLAIN_CVE, docs["live/web01#cves"]["text"])

    def test_a_finding_says_whether_it_is_exploited_and_how_likely_it_is(self):
        text = self.corpus()["live/web01#cves"]["text"]
        line = next(ln for ln in text.splitlines() if KEV_CVE in ln)
        self.assertIn("kev=True", line)
        self.assertIn("epss=0.97", line)
        plain = next(ln for ln in text.splitlines() if PLAIN_CVE in ln)
        self.assertIn("kev=False", plain)

    def test_the_fleet_summary_lists_the_exploited_ones_first_whatever_their_severity(self):
        text = self.corpus()["live/_fleet#cves"]["text"]
        body = text.splitlines()
        self.assertIn("1 on the CISA Known Exploited Vulnerabilities (KEV) list, listed first", body[0])
        lines = [ln for ln in body[1:] if ln.startswith("- ")]
        self.assertTrue(lines[0].startswith(f"- web01: {KEV_CVE} (medium, on the CISA KEV list: exploited in the wild, EPSS 0.97 in xz-utils)"), lines[0])
        self.assertIn(f"- web01: {PLAIN_CVE} (high, EPSS 0.02 in openssl)", lines[1])
        self.assertEqual(len(lines), 2)

    def test_with_no_feed_fetched_nothing_is_flagged(self):
        api.save(api.KEV_EPSS_FILE, {})
        api._LOAD_CACHE.clear()
        text = self.corpus()["live/_fleet#cves"]["text"]
        self.assertNotIn("KEV", text)
        self.assertIn(f"- web01: {PLAIN_CVE} (high in openssl)", text)

    def test_the_stored_findings_are_not_written_to(self):
        self.corpus()
        api._LOAD_CACHE.clear()
        stored = api.load(api.CVE_FINDINGS_FILE)["k9fq3x"]["findings"]
        self.assertTrue(all("kev" not in f and "epss" not in f and "ignored" not in f for f in stored))


class TestTheBuilderOnItsOwn(unittest.TestCase):

    def test_a_kev_listed_medium_is_in_the_summary_and_a_plain_medium_is_not(self):
        docs = rag_index.build_live_state_corpus(
            [{"id": "h", "name": "h"}],
            {"h": {"cves": [{"vuln_id": "A", "severity": "medium", "kev": True}, {"vuln_id": "B", "severity": "medium", "kev": False},
                            {"vuln_id": "C", "severity": "low"}]}})
        text = next(d["text"] for d in docs if d["id"] == "live/_fleet#cves")
        self.assertIn("- h: A (medium, on the CISA KEV list: exploited in the wild)", text)
        self.assertNotIn("B (", text)
        self.assertNotIn("C (", text)

    def test_the_header_counts_each_severity_apart_from_the_exploited(self):
        docs = rag_index.build_live_state_corpus(
            [{"id": "h", "name": "h"}],
            {"h": {"cves": [{"vuln_id": "A", "severity": "critical"}, {"vuln_id": "B", "severity": "high", "kev": True}, {"vuln_id": "C", "severity": "medium", "kev": True}]}})
        text = next(d["text"] for d in docs if d["id"] == "live/_fleet#cves")
        self.assertIn("(1 critical, 1 high, 2 on the CISA Known Exploited Vulnerabilities (KEV) list, listed first)", text)

    def test_a_bad_epss_is_no_epss(self):
        docs = rag_index.build_live_state_corpus(
            [{"id": "h", "name": "h"}], {"h": {"cves": [{"vuln_id": "A", "severity": "high", "epss": "0.9"}, {"vuln_id": "B", "severity": "high", "epss": True}]}})
        text = next(d["text"] for d in docs if d["id"] == "live/_fleet#cves")
        self.assertNotIn("EPSS", text)


if __name__ == "__main__":
    unittest.main()
