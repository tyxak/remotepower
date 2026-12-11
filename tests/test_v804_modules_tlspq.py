"""8.0.4 sweep: a TLS handshake that failed stays a failure when openssl, asked for the key exchange, printed the certificate."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_v803_tls_pq_probe as v803  # noqa: E402  (puts server/cgi-bin on the path)
import tls_monitor  # noqa: E402


@unittest.skipUnless(v803._has_mlkem(), 'this OpenSSL has no ML-KEM')
class TestAHandshakeThatFailedForAnotherReason(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        v803.TestProbeAgainstRealServers.setUpClass.__func__(cls)

    @classmethod
    def tearDownClass(cls):
        v803.TestProbeAgainstRealServers.tearDownClass.__func__(cls)

    serve = v803.TestProbeAgainstRealServers.serve

    def test_a_tls12_server_that_requires_a_client_certificate_keeps_its_error(self):
        port = self.serve(self.ec, '-tls1_2', '-Verify', '1', '-verify_return_error')
        r = tls_monitor._probe_tls('localhost', port, connect_address='127.0.0.1')
        self.assertTrue(r['tls_error'], r)
        self.assertEqual(r['verify_error'], '')


if __name__ == '__main__':
    unittest.main()
