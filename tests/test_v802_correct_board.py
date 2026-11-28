#!/usr/bin/env python3
"""8.0.2: the status board titles its by-site tiles with the name of the site.

GET /api/board?by=site put the site's key in both `key` and `name`, so the wall view showed a random token (nFDs3XxzKOk) where a site name belongs. /api/network-metrics has always
mapped the id to the name. The key stays the id (the page opens the group by it); only the title is the name.
"""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-board-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


LONDON = 'nFDs3XxzKOk'


class TestTheBoardNamesItsSites(RequestCase):

    def setUp(self):
        super().setUp()
        now = int(time.time())
        self.api.save(self.api.SITES_FILE, {LONDON: {'name': 'London DC', 'slug': 'london-dc'}})
        self.put(devices={
            'd1': {'id': 'd1', 'name': 'web01', 'last_seen': now, 'site': LONDON, 'group': 'prod'},
            'd2': {'id': 'd2', 'name': 'web02', 'last_seen': now, 'site': LONDON, 'group': 'prod'},
            'd3': {'id': 'd3', 'name': 'db01', 'last_seen': now, 'site': 'gone-site', 'group': 'db'},
            'd4': {'id': 'd4', 'name': 'app01', 'last_seen': now, 'site': '', 'group': ''},
        })

    def tiles(self, by):
        status, body = self.request('/api/board', query='by=' + by)
        self.assertEqual(status, 200, body)
        return {t['key']: t for t in body['tiles']}

    def test_a_site_tile_is_titled_with_the_name_and_keyed_by_the_id(self):
        t = self.tiles('site')[LONDON]
        self.assertEqual((t['key'], t['name'], t['total']), (LONDON, 'London DC', 2))

    def test_a_site_that_is_gone_and_a_host_with_no_site_keep_what_they_have(self):
        tiles = self.tiles('site')
        self.assertEqual(tiles['gone-site']['name'], 'gone-site')
        self.assertEqual(tiles['(no site)']['name'], '(no site)')

    def test_the_other_views_are_unchanged(self):
        tiles = self.tiles('group')
        self.assertEqual(tiles['prod']['name'], 'prod')
        self.assertEqual(tiles['(no group)']['name'], '(no group)')

    def test_a_group_that_happens_to_carry_the_id_of_a_site_is_not_renamed(self):
        self.put(devices={'d9': {'id': 'd9', 'name': 'x', 'last_seen': int(time.time()), 'group': LONDON}})
        self.assertEqual(self.tiles('group')[LONDON]['name'], LONDON)


if __name__ == '__main__':
    unittest.main()
