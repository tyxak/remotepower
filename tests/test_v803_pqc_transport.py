#!/usr/bin/env python3
"""8.0.3: post-quantum key exchange on the server's TLS, and CNSA 2.0 strength for the certificates the product makes.

The NSA advisory of December 2026 asks for TLS 1.3 with a hybrid post-quantum key exchange, so that traffic recorded today cannot be
decrypted later by a quantum computer, and for P-384 and SHA-384 where a classical signature is still used. What this holds:

- the Docker TLS server block offers the two hybrid ML-KEM groups first, and a real OpenSSL server built from exactly that list
  negotiates each of them with a client that offers only that group (the names are checked by OpenSSL, not by a regex);
- the bare-metal installers write the hybrid line only when the machine's OpenSSL lists ML-KEM, because an older OpenSSL refuses the
  names and nginx would not start;
- `tools/gen-ca.sh` and the Settings button (`_tls_gen_self_signed`) issue P-384 keys signed with SHA-384, read back from the files.
"""
import importlib.util
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault("RP_DATA_DIR", tempfile.mkdtemp())
_ROOT = Path(__file__).resolve().parent.parent
_CGI = _ROOT / "server" / "cgi-bin"
sys.path.insert(0, str(_CGI))

try:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec
except ImportError:                                         # pragma: no cover
    x509 = ec = None

OPENSSL = shutil.which("openssl")
HYBRID = ("X25519MLKEM768", "SecP384r1MLKEM1024")


def _openssl_has_mlkem():
    if not OPENSSL:
        return False
    r = subprocess.run([OPENSSL, "list", "-kem-algorithms"], capture_output=True, text=True, timeout=20)
    return "mlkem768" in r.stdout.lower()


def _docker_groups():
    text = (_ROOT / "docker" / "nginx-docker-tls.conf").read_text()
    m = re.search(r"(?m)^\s*ssl_ecdh_curve\s+([^;]+);", text)
    return m.group(1).split(":") if m else []


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class TestDockerOffersHybridGroups(unittest.TestCase):
    def test_the_hybrid_groups_come_first(self):
        groups = _docker_groups()
        self.assertTrue(groups, "docker/nginx-docker-tls.conf has no ssl_ecdh_curve line")
        self.assertEqual(tuple(groups[:2]), HYBRID)
        # Classical groups stay for clients without ML-KEM.
        self.assertIn("X25519", groups)

    @unittest.skipUnless(_openssl_has_mlkem(), "this OpenSSL has no ML-KEM")
    def test_a_real_openssl_negotiates_each_hybrid_group_from_that_list(self):
        groups = _docker_groups()
        work = Path(tempfile.mkdtemp())
        try:
            key, crt = work / "k.pem", work / "c.pem"
            subprocess.run([OPENSSL, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-sha384", "-nodes",
                            "-keyout", str(key), "-out", str(crt), "-days", "1", "-subj", "/CN=localhost"],
                           check=True, capture_output=True, timeout=60)
            port = _free_port()
            srv = subprocess.Popen([OPENSSL, "s_server", "-quiet", "-www", "-accept", f"127.0.0.1:{port}", "-cert", str(crt),
                                    "-key", str(key), "-groups", ":".join(groups)],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            try:
                deadline = time.time() + 15
                while time.time() < deadline:
                    try:
                        socket.create_connection(("127.0.0.1", port), timeout=1).close()
                        break
                    except OSError:
                        if srv.poll() is not None:
                            self.fail("s_server refused the group list: " + srv.stderr.read().decode(errors="replace"))
                        time.sleep(0.1)
                for g in HYBRID:
                    r = subprocess.run([OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-groups", g, "-brief"],
                                       input=b"", capture_output=True, timeout=30)
                    out = (r.stdout + r.stderr).decode(errors="replace")
                    self.assertIn(f"Negotiated TLS1.3 group: {g}", out, out[-600:])
            finally:
                srv.kill()
                srv.wait(timeout=10)
        finally:
            shutil.rmtree(work, ignore_errors=True)


class TestBareMetalWritesTheLineOnlyWithMlkem(unittest.TestCase):
    def test_gen_ca_and_the_installer_ask_openssl_first(self):
        for rel in ("tools/gen-ca.sh", "install.sh"):
            text = (_ROOT / rel).read_text()
            self.assertIn("openssl list -kem-algorithms", text, rel)
            self.assertIn("X25519MLKEM768:SecP384r1MLKEM1024", text, rel)

    def test_the_template_names_the_line_for_a_real_certificate(self):
        text = (_ROOT / "server" / "conf" / "remotepower.conf").read_text()
        self.assertIn("ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024", text)


def _assert_p384_sha384(case, crt_path):
    cert = x509.load_pem_x509_certificate(Path(crt_path).read_bytes())
    pub = cert.public_key()
    case.assertIsInstance(pub, ec.EllipticCurvePublicKey, crt_path)
    case.assertEqual(pub.curve.name, "secp384r1", crt_path)
    case.assertEqual(cert.signature_hash_algorithm.name, "sha384", crt_path)


@unittest.skipUnless(x509 is not None, "cryptography is not installed")
class TestCertificatesAreP384(unittest.TestCase):
    @unittest.skipUnless(OPENSSL, "no openssl")
    def test_gen_ca_sh(self):
        work = Path(tempfile.mkdtemp())
        try:
            r = subprocess.run(["bash", str(_ROOT / "tools" / "gen-ca.sh"), "--host", "rp.lan", "--host", "10.0.0.5",
                                "--dir", str(work)], capture_output=True, text=True, timeout=120)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            _assert_p384_sha384(self, work / "ca.crt")
            _assert_p384_sha384(self, work / "server.crt")
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def test_the_settings_button(self):
        spec = importlib.util.spec_from_file_location("api_v803_pqc", _CGI / "api.py")
        api = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(api)
        work = Path(tempfile.mkdtemp())
        try:
            out = api._tls_gen_self_signed(["rp.lan", "10.0.0.5"], work)
            self.assertTrue(out.get("ok"))
            _assert_p384_sha384(self, work / "ca.crt")
            _assert_p384_sha384(self, work / "server.crt")
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def test_the_kmip_ca_and_its_leaves_are_rsa_3072_with_sha384(self):
        spec = importlib.util.spec_from_file_location("api_v803_pqc_kmip", _CGI / "api.py")
        api = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(api)
        ca_pem, ca_key, _fp, _na = api._kmip_gen_ca()
        leaf_pem = api._kmip_issue_cert("nas01", ca_pem, ca_key, 30)[0]
        for pem in (ca_pem, leaf_pem):
            cert = x509.load_pem_x509_certificate(pem.encode())
            self.assertGreaterEqual(cert.public_key().key_size, 3072)
            self.assertEqual(cert.signature_hash_algorithm.name, "sha384")

    def test_the_satellite_self_signed_certificate(self):
        text = (_ROOT / "packaging" / "satellite-setup.sh").read_text()
        self.assertIn("ec_paramgen_curve:P-384 -sha384", text)
        self.assertNotIn("rsa:2048", text)


if __name__ == "__main__":
    unittest.main()
