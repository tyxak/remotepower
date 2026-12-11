#!/usr/bin/env python3
"""8.0.4: two signals that stopped short of a reader.

The OpenSSL and OpenSSH versions an agent reports (8.0.3, post-quantum readiness) were not fields of the Data Explorer, so
"which hosts have an OpenSSL older than 3.5" could not be asked. A finding of the AI hunt was an alert and nothing in the
compliance evidence, while a finding of a Detections rule was both.
"""

import importlib.util
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v804-bind-'))

_CGI = Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'
sys.path.insert(0, str(_CGI))

_spec = importlib.util.spec_from_file_location('api_v804_bind', _CGI / 'api.py')
api = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(api)


class TestVersionsAreQueryFields(unittest.TestCase):
    SI = {'openssl_version': '3.0.13', 'ssh_config': {'openssh_version': '9.6p1'}}

    def test_both_versions_are_fields_of_a_host_row(self):
        row = api._qe_device_posture(self.SI)
        self.assertEqual((row.get('openssl_version'), row.get('openssh_version')), ('3.0.13', '9.6p1'))
        for name in ('openssl_version', 'openssh_version'):
            self.assertIn(name, api._QE_DEVICE_FIELDS)

    def test_a_host_that_reported_neither_reads_empty(self):
        row = api._qe_device_posture({})
        self.assertEqual((row.get('openssl_version'), row.get('openssh_version')), ('', ''))


class TestAiHuntIsIntrusionEvidence(unittest.TestCase):

    def setUp(self):
        now = int(time.time())
        api.save(api.DEVICES_FILE, {i: {'name': i, 'token': 't' + i, 'last_seen': now} for i in ('web01', 'web02', 'web03')})
        api.save(api.FLEET_EVENTS_FILE, {'events': [
            {'ts': now, 'event': 'ai_hunt_finding', 'payload': {'device_id': d, 'name': d, 'severity': s}}
            for d, s in (('web01', 'critical'), ('web02', 'high'), ('web03', 'medium'))]})

    def test_high_and_critical_findings_name_their_hosts(self):
        self.assertEqual(sorted(api._compliance_facts().get('detections') or []), ['web01', 'web02'])


if __name__ == '__main__':
    unittest.main()
