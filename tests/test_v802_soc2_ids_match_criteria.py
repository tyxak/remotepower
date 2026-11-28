#!/usr/bin/env python3
"""8.0.2: each SOC 2 row of the compliance report cites the criterion whose text it is about.

The Trust Services Criteria (2017, points of focus revised 2022) read:

    CC6.1  logical access security over protected information assets      CC6.3  roles, and the removal of access
    CC6.7  restricts the transmission, movement and removal of information, and protects it in transit
    CC6.8  controls to prevent or detect unauthorized or malicious software
    CC7.1  detection and monitoring that identifies changes to configurations that introduce new vulnerabilities, and susceptibilities to newly discovered vulnerabilities
    CC7.2  monitoring of system components for anomalies      CC4.1  ongoing and separate evaluations      A1.2  backups and recovery      C1.1  confidential information

Until this round the patch row cited CC6.7 (transmission), the TLS row cited CC6.6 (threats from outside the boundary) under a title that is CC6.7's own wording, and the reboot row
cited CC7.4 (incident response): the guide's own capability table already put vulnerability management under CC7.1 and encryption in transit under CC6.7. The table below says which
control may stand under which criterion. A control that moves is a decision, made in this table with its reason, and a row whose criterion is not listed fails.

A suffix letter (CC7.1b, CC7.1c ...) is a second row under the same criterion.
"""
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))
import compliance  # noqa: E402

# criterion -> the control functions that may stand under it, each with the reason
ALLOWED = {
    'CC4.1': {'_audit_control': 'audit logging is the evidence of ongoing evaluation'},
    'CC6.1': {'_vault_control': 'secrets are held under logical access controls',
              '_remote_access_control': 'sshd settings are logical access security'},
    'CC6.3': {'_privileged_command_control': 'privileged access is recorded and reviewable'},
    'CC6.7': {'_tls_control': 'protects information in transit'},
    'CC6.8': {'_cve_control': 'software with known vulnerabilities is software to be prevented or acted upon'},
    'CC7.1': {'_exposure_detection_control': 'detects configuration changes and new exposure',
              '_eol_software_control': 'software the vendor no longer patches is a susceptibility to newly discovered vulnerabilities',
              '_benchmark_control': 'configuration baselines are configuration standards that are monitored',
              '_patch_control': 'missing security patches are susceptibilities to newly discovered vulnerabilities',
              '_reboot_control': 'a fix that is installed and not running is still a susceptibility'},
    'CC7.2': {'_intrusion_control': 'monitoring for anomalies and intrusions'},
    'A1.2': {'_backup_control': 'backups and recovery'},
    'C1.1': {'_regulated_data_control': 'confidential information is identified and protected'},
}


def _soc2_rows():
    return [(row[1], row[3].__name__) for row in compliance._CONTROLS if row[0] == 'soc2']


def _base(rid):
    """The criterion of a row id: CC7.1c -> CC7.1."""
    m = re.match(r'^(CC\d+\.\d+|[AC]\d+\.\d+)', rid)
    assert m, rid
    return m.group(1)


class TestEverySoc2RowCitesTheCriterionItIsAbout(unittest.TestCase):
    def test_the_population_is_not_empty(self):
        rows = _soc2_rows()
        self.assertGreaterEqual(len(rows), 14, 'the table was read as nearly empty')
        self.assertEqual(len({i for i, _ in rows}), len(rows), 'a criterion id appears twice')

    def test_each_row_stands_under_a_criterion_that_allows_its_control(self):
        wrong = []
        for rid, fn in _soc2_rows():
            base = _base(rid)
            if base not in ALLOWED:
                wrong.append(f'{rid} ({fn}): the criterion {base} is not in the table of this test')
            elif fn not in ALLOWED[base]:
                wrong.append(f'{rid} ({fn}): the table allows {sorted(ALLOWED[base])} under {base}')
        self.assertEqual(wrong, [], '\n'.join(wrong))

    def test_the_table_has_no_entry_that_no_row_uses(self):
        used = {(_base(rid), fn) for rid, fn in _soc2_rows()}
        listed = {(base, fn) for base, fns in ALLOWED.items() for fn in fns}
        self.assertEqual(sorted(listed - used), [], 'a listed pairing that no row has any more: take it out of the table')

    def test_the_three_rows_that_were_cited_wrongly_are_where_the_text_puts_them(self):
        by_fn = dict((fn, rid) for rid, fn in _soc2_rows())
        self.assertEqual(by_fn['_tls_control'], 'CC6.7')
        self.assertTrue(by_fn['_patch_control'].startswith('CC7.1'))
        self.assertTrue(by_fn['_reboot_control'].startswith('CC7.1'))


if __name__ == '__main__':
    unittest.main()
