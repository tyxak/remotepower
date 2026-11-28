#!/usr/bin/env python3
"""Alpine Linux and SLES are in the end-of-life table of operating systems (8.0.2, gaps).

Both were left out on purpose until the table was refreshed on 2026-11-26 ("SLES and Alpine are a decision of their own"). A host on either got no verdict, so the digest, the Checks row, the
compliance control, the risk score, the advisory, the Data Explorer and the alerts all said nothing about an Alpine 3.20 container (security support ended on 2026-04-01) or a SLES 15 SP5
(general support ended on 2024-12-31). The dates are those of the vendors' schedules, taken from endoflife.date as it stood on 2026-11-27: Alpine's end of security support (alpinelinux.org/releases)
and SLES's end of general support (SUSE's lifecycle page). The paid Long Term Service Pack Support is ignored, as the paid extensions of Ubuntu and Red Hat are.

What is held, by running the real functions:

  * the forms a real host writes: Alpine's os-release says VERSION_ID=3.20.3 (three numbers, cut to the release), SLES's says 15.5 for service pack 5 and "15" for a release with no service pack
    (read as 15.0), and the name fallback reads "Alpine Linux v3.20", "SUSE Linux Enterprise Server 15 SP5" and "12-SP5";
  * a service pack that the table does not list gives no verdict. It is never read as the release before it: the major number alone is not a key, so "15.8" cannot fall to the GA row of 15;
  * SLES for SAP Applications (`sles_sap`) is the same schedule under its own label;
  * the verdict reaches the surfaces that read it (a host record with the release is `ended` in the Data Explorer and is in the facts of the compliance report);
  * the two Alpine hosts of the demo run a release the table lists.

No test reads the status of a release whose date is still ahead: it would change on its own when the date passes. The number of days is computed from today's date, as the function does.
"""
import datetime
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-gaps-eol-'))
_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_ROOT / 'server' / 'cgi-bin'))

from request_harness import RequestCase  # noqa: E402


def setUpModule():
    # The demo seeder is loaded under a name of its own in a function: what api and storage hold is put back when the module ends (tests/api_guard.py).
    import api_guard

    api_guard.save(__name__)


def tearDownModule():
    import api_guard

    api_guard.restore(__name__)


def verdict(api, distro, version_id, os_text=''):
    return api._device_os_eol({'os': os_text}, {'os_id': distro, 'version_id': version_id})


def by_name(api, os_text):
    return api._device_os_eol({'os': os_text}, {})


class TestTheForms(RequestCase):

    def test_alpines_os_release_has_three_numbers_and_the_release_is_the_first_two(self):
        v = verdict(self.api, 'alpine', '3.20.3')
        self.assertEqual((v['distro'], v['version'], v['eol_date'], v['label']), ('alpine', '3.20', '2026-04-01', 'Alpine Linux 3.20'))
        self.assertEqual(v['status'], 'eol', 'security support of 3.20 ended on 2026-04-01')
        self.assertEqual(verdict(self.api, 'alpine', '3.19.9')['eol_date'], '2025-11-01')
        self.assertEqual(verdict(self.api, 'alpine', '3.16.9')['eol_date'], '2024-05-23')
        self.assertEqual(verdict(self.api, 'alpine', '3.24.0_alpha20260601')['version'], '3.24', 'an edge build is read as its release')

    def test_a_release_the_table_does_not_list_gives_no_verdict(self):
        for version in ('3', '99.1', '4.0', 'edge', '', '3.'):
            with self.subTest(version=version):
                self.assertIsNone(verdict(self.api, 'alpine', version))

    def test_sles_service_packs_are_read_as_the_two_numbers_of_the_os_release(self):
        for version, day in (('15.5', '2024-12-31'), ('15.4', '2023-12-31'), ('15.6', '2025-12-31'), ('12.5', '2024-10-31'), ('12.4', '2020-06-30'), ('11.4', '2019-03-31')):
            with self.subTest(version=version):
                v = verdict(self.api, 'sles', version)
                self.assertEqual((v['version'], v['eol_date'], v['status']), (version, day, 'eol'))
        v = verdict(self.api, 'sles', '15.5')
        self.assertEqual(v['label'], 'SLES 15.5')

    def test_a_release_with_no_service_pack_names_the_major_number_alone_and_is_the_dot_zero_row(self):
        for version, day in (('15', '2019-12-31'), ('12', '2016-06-30'), ('11', '2010-12-31')):
            with self.subTest(version=version):
                v = verdict(self.api, 'sles', version)
                self.assertEqual((v['version'], v['eol_date']), (version + '.0', day))

    def test_a_service_pack_that_is_not_listed_is_never_read_as_the_release_before_it(self):
        """The cut of a version one part at a time (9.4 -> 9) is for the RHEL family. A SLES key is a pair of numbers: "15.8" must not fall to a row of 15."""
        for version in ('15.8', '15.99', '12.6', '16.2', '17.0', '9'):
            with self.subTest(version=version):
                self.assertIsNone(verdict(self.api, 'sles', version))
                self.assertIsNone(verdict(self.api, 'sles_sap', version))
        self.assertFalse([k for k in self.api._OS_EOL['sles'] if '.' not in k], 'the major number alone is not a key')

    def test_sles_for_sap_is_the_same_schedule_under_its_own_label(self):
        a, b = verdict(self.api, 'sles_sap', '15.4'), verdict(self.api, 'sles', '15.4')
        self.assertEqual((a['eol_date'], a['label']), (b['eol_date'], 'SLES for SAP 15.4'))
        self.assertEqual(b['label'], 'SLES 15.4')
        self.assertIs(self.api._OS_EOL['sles_sap'], self.api._OS_EOL['sles'], 'one schedule, so one correction')

    def test_the_days_are_counted_from_today(self):
        today = datetime.date.today()
        for distro, version in (('alpine', '3.23'), ('sles', '16.0'), ('sles', '15.7'), ('alpine', '3.20')):
            with self.subTest(distro=distro, version=version):
                v = verdict(self.api, distro, version)
                self.assertEqual(v['days'], (datetime.date.fromisoformat(v['eol_date']) - today).days)


class TestTheNameFallback(RequestCase):

    def test_the_names_a_host_writes(self):
        for text, distro, version, date in (
                ('Alpine Linux v3.20', 'alpine', '3.20', '2026-04-01'),
                ('Alpine Linux v3.19.1', 'alpine', '3.19', '2025-11-01'),
                ('SUSE Linux Enterprise Server 15 SP5', 'sles', '15.5', '2024-12-31'),
                ('SUSE Linux Enterprise Server 12-SP5', 'sles', '12.5', '2024-10-31'),
                ('SUSE Linux Enterprise Server 15.6', 'sles', '15.6', '2025-12-31'),
                ('SUSE Linux Enterprise Server 15', 'sles', '15.0', '2019-12-31'),
                ('SUSE Linux Enterprise Server 15 64-bit', 'sles', '15.0', '2019-12-31'),
                ('SUSE Linux Enterprise Server for SAP Applications 15 SP4', 'sles', '15.4', '2023-12-31'),
                ('SLES 12 SP5', 'sles', '12.5', '2024-10-31')):
            with self.subTest(os=text):
                v = by_name(self.api, text)
                self.assertIsNotNone(v)
                self.assertEqual((v['distro'], v['version'], v['eol_date']), (distro, version, date))

    def test_a_name_with_no_release_has_no_verdict(self):
        for text in ('Alpine Linux edge', 'SUSE Linux Enterprise Server', 'Alpine', 'SLES'):
            with self.subTest(os=text):
                self.assertIsNone(by_name(self.api, text))

    def test_opensuse_and_the_other_distributions_are_still_read_as_before(self):
        self.assertEqual((by_name(self.api, 'openSUSE Leap 15.6')['distro'], by_name(self.api, 'openSUSE Leap 15.6')['version']), ('opensuse-leap', '15.6'))
        self.assertEqual(by_name(self.api, 'Ubuntu 22.04.4 LTS')['version'], '22.04')
        self.assertEqual(by_name(self.api, 'Debian GNU/Linux 12 (bookworm)')['version'], '12')


class TestTheTable(RequestCase):

    def test_the_dates_of_a_distribution_do_not_go_back_with_the_release(self):
        """Alpine's releases follow one another. SLES's majors overlap (SLES 11 SP4 outlived SLES 12.0), so its service packs are compared inside one major."""
        for distro, group in (('alpine', lambda key: 0), ('sles', lambda key: key[0])):
            rows = sorted(((tuple(int(x) for x in k.split('.')), v) for k, v in self.api._OS_EOL[distro].items()))
            checked = 0
            for (a, da), (b, db) in zip(rows, rows[1:]):
                if group(a) != group(b):
                    continue
                checked += 1
                with self.subTest(distro=distro, a=a, b=b):
                    self.assertLessEqual(da, db, f'{distro} {a} ends after {b}')
            self.assertGreater(checked, 15, f'{distro}: the loop measured too few pairs')

    def test_every_alpine_release_from_3_0_is_listed_and_the_labels_are_set(self):
        have = set(self.api._OS_EOL['alpine'])
        self.assertTrue({'3.%d' % n for n in range(0, 25)} <= have)
        self.assertEqual((self.api._OS_EOL_LABELS['alpine'], self.api._OS_EOL_LABELS['sles'], self.api._OS_EOL_LABELS['sles_sap']), ('Alpine Linux', 'SLES', 'SLES for SAP'))

    def test_the_comment_above_the_table_names_the_two_schedules_the_dates_come_from(self):
        src = (_ROOT / 'server' / 'cgi-bin' / 'api.py').read_text(encoding='utf-8')
        head = src[src.index('# v3.4.1: end-of-life OS table'):src.index('_OS_EOL = {')]
        for word in ('endoflife.date', 'alpinelinux.org/releases', "SUSE's lifecycle page", 'Long Term Service Pack Support'):
            self.assertIn(word, head, 'the source of the dates is in the code, not in a report')
        self.assertNotIn('SLES and Alpine\n# are a decision of their own', head, 'the old sentence that left them out is gone')

    def test_the_checks_guide_names_every_distribution_of_the_table(self):
        """The labels of the table, from the registry by import: a distribution added to it has to be said in the guide, where a reader looks for whether theirs is covered."""
        text = ' '.join((_ROOT / 'docs' / 'checks.md').read_text(encoding='utf-8').split())
        sentence = text[text.index('The Linux releases that have a date are those of'):]
        sentence = sentence[:sentence.index('. The date is')]   # the list of distributions only: 'SLES' is named again in the sentence about paid extensions
        labels = set(self.api._OS_EOL_LABELS.values())
        self.assertGreaterEqual(len(labels), 13, 'the control: the registry was read')
        self.assertEqual(set(self.api._OS_EOL_LABELS), set(self.api._OS_EOL), 'every key of the table has a label and the other way round')
        for label in sorted(labels):
            with self.subTest(label=label):
                self.assertIn(label.replace(' for SAP', ''), sentence)

    def test_the_old_decision_is_not_left_in_the_docs(self):
        for doc in ('docs/data-explorer.md', 'docs/checks.md', 'docs/risk.md', 'docs/compliance.md', 'CHANGELOG.md'):
            text = ' '.join((_ROOT / doc).read_text(encoding='utf-8').split())
            self.assertNotRegex(text, r'SLES and Alpine (?:are|stay) not (?:listed|in)', doc)


class TestTheSurfacesThatReadTheVerdict(RequestCase):

    def host(self, name, os_text, release):
        return {'name': name, 'os': os_text, 'monitored': True, 'last_seen': int(time.time()), 'os_release': release, 'sysinfo': {}}

    def test_the_data_explorer_and_the_compliance_facts_see_the_two_distributions(self):
        self.put({
            'a1': self.host('alp320', 'Alpine Linux v3.20', {'id': 'alpine', 'version_id': '3.20.3'}),
            's1': self.host('sles155', 'SUSE Linux Enterprise Server 15 SP5', {'id': 'sles', 'version_id': '15.5'}),
            's2': self.host('sap154', 'SUSE Linux Enterprise Server for SAP Applications 15 SP4', {'id': 'sles_sap', 'version_id': '15.4'}),
            'u1': self.host('ubu2404', 'Ubuntu 24.04 LTS', {'id': 'ubuntu', 'version_id': '24.04'}),
        })
        rows = {r['device_id']: r for r in self.api._qe_devices_rows()}
        self.assertEqual({k: (rows[k]['os_support'], rows[k]['os_eol_date']) for k in ('a1', 's1', 's2')},
                         {'a1': ('ended', '2026-04-01'), 's1': ('ended', '2024-12-31'), 's2': ('ended', '2023-12-31')})
        self.assertNotEqual(rows['u1']['os_support'], 'ended')
        facts = self.api._compliance_facts(self.api.load(self.api.DEVICES_FILE))
        self.assertEqual(sorted(facts['eol_os']), ['alp320 (Alpine Linux 3.20)', 'sap154 (SLES for SAP 15.4)', 'sles155 (SLES 15.5)'])

    def test_the_backend_under_test_is_the_one_asked_for(self):
        self.assertEqual(self.api._storage_backend(), os.environ.get('RP_STORAGE_BACKEND') or 'json')


class TestTheDemo(unittest.TestCase):
    """The seeder is a script, so it is read as text: the two Alpine hosts, the table of releases the demo writes into their records, and the table of the server agree."""

    SRC = (_ROOT / 'packaging' / 'seed-demo-data.py').read_text(encoding='utf-8')

    def test_the_alpine_hosts_run_a_release_the_table_lists_and_the_record_of_each_says_so(self):
        os_texts = sorted(set(re.findall(r"'os': '(Alpine [0-9.]+)'", self.SRC)))
        self.assertEqual(len(re.findall(r"'os': 'Alpine [0-9.]+'", self.SRC)), 2, 'the two Alpine hosts of the demo')
        self.assertEqual(len(os_texts), 1, os_texts)
        release = os_texts[0].split()[1]
        m = re.search(r"_DEMO_OS_RELEASE = \{[^}]*'" + re.escape(os_texts[0]) + r"': \('alpine', '([0-9.]+)'\)", self.SRC)
        self.assertIsNotNone(m, 'the release table of the demo names the release of the hosts')
        self.assertEqual(m.group(1), release)
        # the server's own table, read from its source: the seeder runs in another process
        table_src = (_ROOT / 'server' / 'cgi-bin' / 'api.py').read_text(encoding='utf-8')
        alpine = table_src[table_src.index("    'alpine':         {"):table_src.index("    'sles':           {")]
        self.assertIn("'%s':" % release, alpine, 'the demo runs a release the table has a date for')
        day = re.search(r"'%s': '([0-9-]{10})'" % re.escape(release), alpine).group(1)
        self.assertGreater(day, '2026-11-28', 'the demo hosts run a release that was still supported when the seeder was last refreshed: a release past its end of life would put findings on the demo')

    def test_the_demo_names_no_person_or_host_of_the_maintainer(self):
        """The sample data uses alice and example.com. The pattern is written with a character class in each name, so this file does not spell what it forbids."""
        found = re.findall(r'j[a]kob|j[a]ove|overg[a]ard|tv[i]pper', self.SRC.lower())
        self.assertEqual(found, [])
        self.assertIn('alice@workstation', self.SRC, 'the control: the sample key comment is there, with the name of the demo account')


class TestTheDemoRecords(unittest.TestCase):
    """The records of the hosts the demo builds (`build_devices` of the seeder, run here without writing anything)."""

    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location('rp_gaps_seed_demo', _ROOT / 'packaging' / 'seed-demo-data.py')
        cls.seed = importlib.util.module_from_spec(spec)
        sys.modules['rp_gaps_seed_demo'] = cls.seed
        spec.loader.exec_module(cls.seed)
        cls.devices = cls.seed.build_devices()

    @classmethod
    def tearDownClass(cls):
        sys.modules.pop('rp_gaps_seed_demo', None)

    def test_every_agented_host_that_sends_counters_lists_the_interface_they_are_for(self):
        """Nine Linux hosts sent `network_io` and no `network` list, so the interfaces entity had no row for them and the Network card of their drawers had nothing to join."""
        with_io = {k: v for k, v in self.devices.items() if (v.get('sysinfo') or {}).get('network_io')}
        self.assertGreaterEqual(len(with_io), 14, 'the control: the fleet of the demo was measured')
        missing = sorted(k for k, v in with_io.items() if not (v['sysinfo'].get('network')))
        self.assertEqual(missing, [], 'agented hosts that send counters and list no interface')
        for k, v in with_io.items():
            with self.subTest(host=k):
                names = [n['iface'] for n in v['sysinfo']['network']]
                self.assertIn(v['sysinfo']['network_io'][0]['iface'], names)
                for n in v['sysinfo']['network']:
                    self.assertTrue(n['ip'] and n['mac'])

    def test_the_nine_hosts_name_their_interface_as_that_kind_of_host_does(self):
        self.assertEqual(sorted(self.seed._DEMO_NIC), ['bk01', 'gt01', 'ha01', 'jf01', 'nc01', 'ng01', 'pi1', 'pr01', 'vw01'])
        for k, iface in self.seed._DEMO_NIC.items():
            self.assertEqual(self.devices[k]['sysinfo']['network'][0]['iface'], iface)
        self.assertEqual({self.devices[k]['sysinfo']['network'][0]['ip'] for k in ('ha01', 'vw01')}, {'10.0.2.50', '10.0.2.70'}, 'the address is the host\'s own')

    def test_the_windows_laptop_and_the_mac_carry_what_their_agents_send_now(self):
        win, mac = self.devices['wks01']['sysinfo'], self.devices['mbp01']['sysinfo']
        for si in (win, mac):
            self.assertTrue(si['gateway']['reachable'] is True and si['gateway']['ip'] == '10.0.3.1' and si['gateway']['latency_ms'] > 0)
            self.assertEqual(len(si['logged_in']), 1)
            self.assertTrue(si['usb'] and all(re.fullmatch(r'[0-9a-f]{4}:[0-9a-f]{4}', k) for k in si['usb']), si['usb'])
        self.assertEqual(win['clock'], {'synced': True}, 'the Windows agent sends whether the clock is synchronised and no offset')

    def test_a_linux_host_is_not_given_what_belongs_to_the_other_two_systems(self):
        linux = self.devices['ng01']['sysinfo']
        self.assertNotEqual(linux.get('gateway', {}).get('ip'), '10.0.3.1')


if __name__ == '__main__':
    unittest.main()
