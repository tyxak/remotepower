#!/usr/bin/env python3
"""The browser extensions that deserve a look are a row of the Checks page (8.0.2, data binding).

The services to restart and the SQL Server of a host were rows of the Checks page; the browser extensions were a card on the Patches page and nothing on the page that lists a host's
posture. The row `browser_extensions` (group posture) is a warning when an extension of the host's accounts deserves a look (it reads every site together with its cookies or the
history, talks to a program on the host, controls the traffic of the browser, debugs pages or manages other extensions) and ok otherwise; a host that sent no list has no row. The count
is the one of the Data Explorer, the advisory and the report (`browser_extensions.counts`), and the name of the row is a text the page already translates.

Driven through the real handlers (a host's checks and the fleet's) over hosts stored through the storage layer (JSON and SQLite); the list goes through the server's own cleaning.
"""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-checks-bind-'))
_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_HERE.parent / 'server' / 'cgi-bin'))

import browser_extensions as be  # noqa: E402
from request_harness import RequestCase  # noqa: E402

NOW = 0     # taken in setUpModule, when the tests start: a clock read at import is up to an hour old when discover gets to this module
RISKY = {'browser': 'chrome', 'user': 'alice', 'profile': 'Default', 'id': 'a' * 32, 'name': 'Proxy tool', 'permissions': ['proxy', 'cookies'], 'hosts': ['<all_urls>']}
PLAIN = {'browser': 'firefox', 'user': 'bob', 'profile': 'x', 'id': 'plain@example.org', 'name': 'Dark mode', 'permissions': ['storage'], 'hosts': []}


def host(name, **si):
    return {'name': name, 'os': 'Ubuntu 24.04', 'monitored': True, 'last_seen': NOW, 'sysinfo': si}


DEVICES = {
    'risky': host('risky', browser_extensions=be.clean({'items': [RISKY, PLAIN]})),
    'plain': host('plain', browser_extensions=be.clean({'items': [PLAIN]})),
    'none': host('none', browser_extensions=be.clean({'items': []})),
    'silent': host('silent'),
    'junk': host('junk', browser_extensions=5),
}


def setUpModule():
    global NOW
    NOW = int(time.time())
    for h in DEVICES.values():
        h['last_seen'] = NOW


class TestTheRow(RequestCase):

    def setUp(self):
        super().setUp()
        self.put(DEVICES)

    def row(self, dev_id):
        st, out = self.request('/api/devices/%s/checks' % dev_id)
        self.assertEqual(st, 200, out)
        rows = out['checks'] if isinstance(out, dict) else out
        return next((r for r in rows if r['key'] == 'browser_extensions'), None)

    def test_a_host_with_an_extension_that_deserves_a_look_has_a_warning(self):
        r = self.row('risky')
        self.assertEqual((r['name'], r['group'], r['status'], r['output'], r['enabled']), ('Browser extensions', 'posture', 'warning', '1 of 2 extensions deserve a look', True))

    def test_a_host_whose_extensions_are_plain_is_ok_and_says_how_many(self):
        self.assertEqual((self.row('plain')['status'], self.row('plain')['output']), ('ok', '1 extension, none that deserve a look'))
        self.assertEqual((self.row('none')['status'], self.row('none')['output']), ('ok', 'none'), 'a host that sent an empty list said it has none')

    def test_a_host_that_sent_no_list_and_a_list_that_is_not_one_have_no_row(self):
        self.assertIsNone(self.row('silent'))
        self.assertIsNone(self.row('junk'))

    def test_the_count_is_the_one_of_the_data_explorer(self):
        rows = {r['name']: r for r in self.api._qe_devices_rows()}
        for dev_id in ('risky', 'plain', 'none'):
            ext = rows[dev_id]['extensions']
            risky = rows[dev_id]['extensions_risky']
            r = self.row(dev_id)
            self.assertEqual(r['status'], 'warning' if risky else 'ok', dev_id)
            if risky:
                self.assertTrue(r['output'].startswith('%d of ' % risky), r['output'])
            self.assertEqual((ext, risky) == (0, 0), r['output'] == 'none', dev_id)

    def test_the_fleets_checks_hold_it_too(self):
        st, out = self.request('/api/checks')
        self.assertEqual(st, 200, out)
        mine = sorted((h['name'], c['status']) for h in out['hosts'] for c in h['checks'] if c['key'] == 'browser_extensions')
        self.assertEqual(mine, [('none', 'ok'), ('plain', 'ok'), ('risky', 'warning')])

    def test_the_name_of_the_row_is_in_the_dictionary_of_all_six_languages(self):
        js = (_HERE.parent / 'server' / 'html' / 'static' / 'js' / 'i18n.js').read_text(encoding='utf-8')
        line = next(ln for ln in js.splitlines() if ln.strip().startswith('"Browser extensions":'))
        for lang in ('fr', 'de', 'zh', 'hi', 'es', 'ar'):
            self.assertIn('"%s":' % lang, line)


if __name__ == '__main__':
    unittest.main()
