#!/usr/bin/env python3
"""8.0.4: the demo's AI hunt data has the shape the server writes.

The log entry of a run that read lines carries the figures the debug log draws; without `kept` and `alerts` the tab showed the word "undefined". A finding also leaves an
alert, a row in the attackers table and, when it blocked, a block, and the demo had none of the three.
"""

import ast
import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-seedhunt-'))
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'server' / 'cgi-bin'))

import aihunt as H  # noqa: E402

_spec = importlib.util.spec_from_file_location('seed_demo_hunt', ROOT / 'packaging' / 'seed-demo-data.py')
seed = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(seed)


def run_entry_keys():
    """The keys of an `ok` entry of the debug log, read from aihunt_handlers by syntax tree: the `trace` dict and the `_note('ok', ...)` call."""
    tree = ast.parse((ROOT / 'server' / 'cgi-bin' / 'aihunt_handlers.py').read_text())
    keys = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'trace' for t in node.targets):
            keys |= {k.value for k in node.value.keys}
        if isinstance(node, ast.Call) and getattr(node.func, 'id', '') == '_note' and node.args and getattr(node.args[0], 'value', '') == 'ok':
            keys |= {k.arg for k in node.keywords if k.arg}
    return keys


class TestTheDemoHunt(unittest.TestCase):

    def test_the_run_entry_has_every_figure_the_server_writes(self):
        wanted = run_entry_keys()
        self.assertGreaterEqual(len(wanted), 12, wanted)
        ok = [r for r in seed.build_ai_hunt()['log'] if r['outcome'] == 'ok']
        self.assertTrue(ok)
        for row in ok:
            self.assertEqual(sorted(wanted - set(row)), [])
            self.assertEqual(sum(f[1] for f in row['files']), row['lines'])
            self.assertEqual(sum(f[2] for f in row['files']), row['held'])

    def test_a_finding_has_its_alert_its_attacker_and_its_block(self):
        found = seed.build_ai_hunt()['findings']
        self.assertTrue(found)
        intel = seed.build_ip_intel()
        alerts = [a for a in seed.build_alerts()['alerts'] if a['event'] == 'ai_hunt_finding']
        blocked = 0
        for f in found:
            self.assertTrue([a for a in alerts if a['device_id'] == f['device_id'] and a['payload']['label'] == f['title']], f['title'])
            for ip in f['ips']:
                self.assertEqual(intel['attackers'][ip]['devices'][f['device_id']]['unit'], 'ai-hunt', ip)
            for act in f['actions']:
                if act['done']:
                    blocked += 1
                    self.assertEqual(intel['blocks'][f['device_id']][act['ip']]['kind'], 'ai')
        self.assertTrue(blocked, 'no finding of the demo blocked anything')

    def test_the_demo_settings_are_ones_the_server_accepts_and_the_hunt_is_off(self):
        cfg = seed.build_config()['ai_hunt']
        _new, err = H.clean_update(cfg, {})
        self.assertIsNone(err)
        self.assertFalse(cfg['enabled'])
        self.assertEqual(sorted(cfg['hosts']), sorted(f['device_id'] for f in seed.build_ai_hunt()['findings']))


if __name__ == '__main__':
    unittest.main()
