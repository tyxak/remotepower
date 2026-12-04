#!/usr/bin/env python3
"""8.0.3: the TLS monitor reports post-quantum readiness for each target.

Driven against real OpenSSL servers on loopback (the monitor allows loopback on purpose, for internal certificates):

- a server that offers the hybrid ML-KEM groups is reported `pq_kex: yes` with the group it picked;
- a server limited to classical groups is reported `no` with that group; a TLS 1.2-only server is `no`;
- TLS version, cipher, the certificate's key (RSA-3072, EC P-384) and signature algorithm come back from the probe;
- without an openssl that knows ML-KEM the answer is `unknown` with the reason, never `no`;
- the list route serves the new fields and the certificate chain (which the detail view drew and the route never sent).
"""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("RP_DATA_DIR", tempfile.mkdtemp())
_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT / "server" / "cgi-bin"))

import tls_monitor  # noqa: E402

OPENSSL = shutil.which("openssl")


def _has_mlkem():
    if not OPENSSL:
        return False
    r = subprocess.run([OPENSSL, "list", "-kem-algorithms"], capture_output=True, text=True, timeout=20)
    return "mlkem768" in r.stdout.lower()


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@unittest.skipUnless(_has_mlkem(), "this OpenSSL has no ML-KEM")
class TestProbeAgainstRealServers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = Path(tempfile.mkdtemp(prefix="rp-tlspq-"))
        cls.ec = (cls.work / "ec.key", cls.work / "ec.crt")
        cls.rsa = (cls.work / "rsa.key", cls.work / "rsa.crt")
        for (key, crt), newkey in ((cls.ec, ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384"]),
                                   (cls.rsa, ["-newkey", "rsa:3072"])):
            subprocess.run([OPENSSL, "req", "-x509", *newkey, "-sha384", "-nodes", "-keyout", str(key), "-out", str(crt),
                            "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"],
                           check=True, capture_output=True, timeout=120)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.work, ignore_errors=True)

    def serve(self, pair, *extra):
        port = _free_port()
        srv = subprocess.Popen([OPENSSL, "s_server", "-quiet", "-www", "-accept", f"127.0.0.1:{port}", "-cert", str(pair[1]),
                                "-key", str(pair[0]), *extra], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.addCleanup(lambda: (srv.kill(), srv.wait(timeout=10)))
        deadline = time.time() + 15
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                return port
            except OSError:
                if srv.poll() is not None:
                    self.fail("s_server did not start: " + srv.stderr.read().decode(errors="replace"))
                time.sleep(0.1)
        self.fail("s_server did not answer")

    def probe(self, port):
        return tls_monitor._probe_tls("localhost", port, connect_address="127.0.0.1")

    def test_a_hybrid_server_is_yes(self):
        port = self.serve(self.ec, "-groups", "X25519MLKEM768:SecP384r1MLKEM1024:X25519")
        r = self.probe(port)
        self.assertEqual(r["tls_error"], "")
        self.assertEqual(r["pq_kex"], "yes", r)
        self.assertEqual(r["kex_group"], "X25519MLKEM768")
        self.assertEqual(r["tls_version"], "TLSv1.3")
        self.assertTrue(r["cipher"].startswith("TLS_"), r["cipher"])
        self.assertEqual((r["key_type"], r["key_bits"]), ("EC P-384", 384))
        self.assertEqual(r["sig_alg"], "ecdsa-with-SHA384")

    def test_the_p384_hybrid_alone_is_yes_and_its_certificate_is_still_read(self):
        # Python's ssl module does not offer SecP384r1MLKEM1024, so its handshake fails; the certificate comes from openssl.
        port = self.serve(self.ec, "-groups", "SecP384r1MLKEM1024")
        r = self.probe(port)
        self.assertEqual((r["pq_kex"], r["kex_group"]), ("yes", "SecP384r1MLKEM1024"), r)
        self.assertEqual(r["tls_error"], "")
        self.assertEqual(r["subject"], "CN=localhost")
        self.assertGreater(r["expires_at"], 0)
        self.assertEqual((r["key_type"], r["tls_version"]), ("EC P-384", "TLSv1.3"))
        self.assertTrue(r["verify_error"].startswith("not verified"), r["verify_error"])

    def test_a_server_with_no_group_in_common_keeps_the_tls_error(self):
        port = self.serve(self.ec, "-groups", "ffdhe8192")
        r = self.probe(port)
        self.assertTrue(r["tls_error"], r)
        self.assertNotEqual(r["pq_kex"], "yes")

    def test_a_classical_server_is_no(self):
        port = self.serve(self.rsa, "-groups", "X25519:secp384r1")
        r = self.probe(port)
        self.assertEqual((r["pq_kex"], r["kex_group"]), ("no", "X25519"), r)
        self.assertEqual((r["key_type"], r["key_bits"]), ("RSA", 3072))
        self.assertEqual(r["sig_alg"], "sha384WithRSAEncryption")

    def test_a_tls12_server_is_no(self):
        port = self.serve(self.ec, "-tls1_2")
        r = self.probe(port)
        self.assertEqual(r["tls_version"], "TLSv1.2")
        self.assertEqual(r["pq_kex"], "no", r)
        self.assertIn("TLSv1.2", r["pq_error"])

    def test_without_an_openssl_that_knows_mlkem_it_is_unknown(self):
        port = self.serve(self.ec, "-groups", "X25519MLKEM768")
        with mock.patch.object(tls_monitor, "_OPENSSL_PQ", [""]):
            r = self.probe(port)
        self.assertEqual(r["pq_kex"], "unknown")
        self.assertIn("OpenSSL 3.5", r["pq_error"])
        self.assertEqual(r["tls_version"], "TLSv1.3", "the main probe still reports")


class TestNothingListensIsUnknownNotNo(unittest.TestCase):
    def test_closed_port(self):
        r = tls_monitor._probe_pq_kex("127.0.0.1", _free_port(), "localhost")
        self.assertNotEqual(r["pq_kex"], "yes")
        if _has_mlkem():
            self.assertEqual(r["pq_kex"], "unknown", r)
            self.assertTrue(r["pq_error"])

    def test_a_host_name_that_reads_as_an_option_is_not_passed(self):
        with mock.patch.object(tls_monitor, "_OPENSSL_PQ", ["/bin/false"]):
            r = tls_monitor._probe_pq_kex("127.0.0.1", 443, "-proxy")
        self.assertEqual(r["pq_error"], "host name not usable")

    def test_only_an_ip_literal_is_dialled(self):
        with mock.patch.object(tls_monitor, "_OPENSSL_PQ", ["/bin/false"]):
            r = tls_monitor._probe_pq_kex("example.com", 443, "example.com")
        self.assertEqual(r["pq_error"], "no vetted address")


class TestTheListRouteServesTheFields(unittest.TestCase):
    def test_fields_and_chain(self):
        src = (_ROOT / "server" / "cgi-bin" / "tls_ct_handlers.py").read_text()
        for k in ("chain", "tls_version", "cipher", "key_type", "key_bits", "sig_alg", "pq_kex", "kex_group", "pq_error"):
            self.assertIn(f"'{k}':", src, k)
        js = (_ROOT / "server" / "html" / "static" / "js" / "app-network.js").read_text()
        self.assertIn("_tlsPqHtml(t)", js)


if __name__ == "__main__":
    unittest.main()
