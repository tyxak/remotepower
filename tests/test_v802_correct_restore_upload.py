#!/usr/bin/env python3
"""8.0.2: a restore through the dashboard can take an archive.

The restore uploads the archive in the body of POST /api/backup/restore. The shipped nginx configurations cap every request body at 2m, and the app's own limit (MAX_BODY_BYTES, 50 MB,
answered as a JSON message) was never reached: nginx answered 413 first, for any archive of a real installation. This route has a location of its own that takes a larger body, and every
other route keeps the 2m cap.

Read from the shipped files (bare metal and Docker) with the precedence model of tests/test_v703_nginx_location_precedence.py; the cap is compared with the app's own limit read from the
source, so a change to either one has to move the other. (No nginx binary is needed. test_v741_nginx_host_port starts a real one where there is one.)
"""
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_v703_nginx_location_precedence import parse_locations, resolve  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
LOCATIONS = {'bare-metal': ROOT / 'server' / 'conf' / 'remotepower-locations.conf', 'docker': ROOT / 'docker' / 'nginx-docker-locations.conf'}
SERVER_BLOCKS = [ROOT / 'server' / 'conf' / 'remotepower.conf', ROOT / 'docker' / 'nginx-docker.conf', ROOT / 'docker' / 'nginx-docker-tls.conf', ROOT / 'install.sh']
ROUTE = '/api/backup/restore'


def block_of(text, header):
    """The text between the braces of the location that starts with `header`."""
    start = text.index(header)
    i = text.index('{', start)
    depth = 0
    for j in range(i, len(text)):
        if text[j] == '{':
            depth += 1
        elif text[j] == '}':
            depth -= 1
            if depth == 0:
                return text[i + 1:j]
    raise ValueError('unbalanced block')


def app_limit_bytes():
    m = re.search(r'^MAX_BODY_BYTES\s*=\s*(\d+)\s*\*\s*1024\s*\*\s*1024', (ROOT / 'server' / 'cgi-bin' / 'api.py').read_text(encoding='utf-8'), re.M)
    assert m, 'MAX_BODY_BYTES was not found'
    return int(m.group(1)) * 1024 * 1024


class TestTheRestoreRouteTakesAnArchive(unittest.TestCase):

    def test_the_app_limit_was_read(self):
        self.assertEqual(app_limit_bytes(), 50 * 1024 * 1024)

    def test_the_route_has_a_location_of_its_own_that_wins(self):
        for name, path in LOCATIONS.items():
            with self.subTest(config=name):
                self.assertEqual(resolve(parse_locations(path.read_text(encoding='utf-8')), ROUTE), ('exact', ROUTE))

    def test_the_location_takes_a_body_larger_than_the_limit_of_the_app(self):
        for name, path in LOCATIONS.items():
            with self.subTest(config=name):
                text = path.read_text(encoding='utf-8')
                block = block_of(text, 'location = %s ' % ROUTE)
                m = re.search(r'client_max_body_size\s+(\d+)m\s*;', block)
                self.assertTrue(m, 'the location sets no body size')
                self.assertGreater(int(m.group(1)) * 1024 * 1024, app_limit_bytes(), 'nginx has to let the body reach the app, which answers a too-large one itself')
                self.assertRegex(block, r'client_body_timeout\s+\d+s\s*;')       # a large upload over a slow link: the 10s of the server block is the gap between two reads

    def test_the_location_proxies_to_the_app_and_takes_only_post(self):
        for name, path in LOCATIONS.items():
            with self.subTest(config=name):
                block = block_of(path.read_text(encoding='utf-8'), 'location = %s ' % ROUTE)
                self.assertIn('proxy_pass http://127.0.0.1:8090;', block)
                self.assertRegex(block, r'limit_except\s+POST\s*\{\s*deny all;\s*\}')
                self.assertIn('proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;', block)
                self.assertIn('proxy_hide_header X-Content-Type-Options;', block)

    def test_no_other_location_takes_a_larger_body(self):
        for name, path in LOCATIONS.items():
            with self.subTest(config=name):
                text = path.read_text(encoding='utf-8')
                self.assertEqual(len(re.findall(r'^\s*client_max_body_size\b', text, re.M)), 1, 'only the restore location sets a body size')

    def test_every_other_route_keeps_the_cap_of_the_server_block(self):
        for path in SERVER_BLOCKS:
            with self.subTest(file=path.name):
                self.assertRegex(path.read_text(encoding='utf-8'), r'client_max_body_size\s+2m\s*;')


if __name__ == '__main__':
    unittest.main()
