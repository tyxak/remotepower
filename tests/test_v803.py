#!/usr/bin/env python3
"""v8.0.3 "Crypt0Matters": release pins.

Loosened at the v8.0.4 bump: the strict version pins live in tests/test_v804.py now; this file keeps the shape checks and the list of guards the release carries.
Headline: post-quantum cryptography. Agent updates and commands carry an ML-DSA-87 signature beside the GPG one, nginx offers a hybrid ML-KEM
key exchange, the certificates RemotePower makes are P-384 with SHA-384, and a readiness view says which hosts and TLS servers are ready.
"""

import re
import unittest
from pathlib import Path

_ROOT = Path(__file__).parent.parent

V = "8.0.3"
CODENAME = "Crypt0Matters"


class TestTheReleaseStaysDocumented(unittest.TestCase):

    def test_version_doc_exists_and_is_titled(self):
        p = _ROOT / f"docs/v{V}.md"
        self.assertTrue(p.exists(), f"docs/v{V}.md missing")
        self.assertIn(f'# RemotePower v{V} — "{CODENAME}"', p.read_text())

    def test_it_is_still_in_the_kept_windows(self):
        readme = (_ROOT / "README.md").read_text()
        self.assertTrue(re.search(rf"^- \*\*v{re.escape(V)}", readme, re.M))
        html = (_ROOT / "server/html/index.html").read_text()
        self.assertIn(V, re.findall(r"What's new — v(\d+\.\d+\.\d+)", html))
        head = html[:html.index(f"What's new — v{V}")]
        self.assertIn(CODENAME.lower(), head[head.rindex('data-keywords="'):].lower(), "data-keywords must carry the codename for doc search")

    def test_the_changelog_still_has_its_entry(self):
        self.assertIn(f'## v{V} — "{CODENAME}"', (_ROOT / "CHANGELOG.md").read_text())


class TestTheReleaseContainsItsGuards(unittest.TestCase):
    """A release pin, not a behavioural one: each file carries its own proof. This pins that they ship."""

    FILES = (
        "tests/test_v803.py",                # the release pins themselves
        "tests/test_v803_mldsa.py",          # ML-DSA-87 signatures of updates and commands, checked by the agents' standard-library verifier
        "tests/test_v803_tls_pq_probe.py",   # the TLS monitor against real openssl servers: hybrid, classical and ML-KEM-only
        "tests/test_v803_host_pq_crypto.py", # sshd key exchange, OpenSSH and OpenSSL versions, and the two check rows
        "tests/test_v803_pq_readiness.py",   # the pins each agent reports, the heartbeat, the readiness counts and the route
    )

    def test_every_guard_file_exists(self):
        self.assertGreater(len(self.FILES), 0)
        for rel in self.FILES:
            self.assertTrue((_ROOT / rel).exists(), rel)


if __name__ == "__main__":
    unittest.main()
