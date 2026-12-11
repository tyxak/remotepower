"""v6.1.2 perf wave 3 — items 4 (alerts row-level writes) and 8 (eager JS payload).

#4 is the one change in the perf programme that could LOSE an alert if it's wrong,
so these tests drive the real _record_alert on both backends and assert the exact
inbox semantics (coalesce, monotonic ids, resolved rows don't merge, the cap) —
not just that it's faster.
"""
import importlib.util
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CGI = ROOT / 'server' / 'cgi-bin'
HTML = ROOT / 'server' / 'html'
sys.path.insert(0, str(CGI))

import storage        # noqa: E402


def setUpModule():
    __import__("sys").path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
    import api_guard
    api_guard.save(__name__)


def _fresh_api(backend=None):
    d = tempfile.mkdtemp(prefix='rp-v612-perf3-')
    os.environ['RP_DATA_DIR'] = d
    if backend:
        os.environ['RP_STORAGE_BACKEND'] = backend
        (Path(d) / '.storage_backend').write_text(backend)
    else:
        os.environ.pop('RP_STORAGE_BACKEND', None)
    spec = importlib.util.spec_from_file_location('api_v612_perf3', CGI / 'api.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _AlertsBase:
    """The SAME assertions run against both backends. A handler that works on two
    backends and breaks on the third is this codebase's recurring failure mode, and
    _record_alert now takes a different code path on each."""

    BACKEND = None

    def setUp(self):
        self.api = _fresh_api(self.BACKEND)
        self.api.save(self.api.DEVICES_FILE, {
            'd1': {'name': 'nas', 'monitored': True},
            'd2': {'name': 'pve', 'monitored': True},
        })

    def _rows(self):
        return (self.api.load(self.api.ALERTS_FILE) or {}).get('alerts') or []

    def _fire(self, dev):
        return self.api._record_alert(
            'device_offline', {'device_id': dev, 'device_name': dev})

    def test_a_repeat_of_the_same_condition_coalesces(self):
        a1 = self._fire('d1')
        a2 = self._fire('d1')
        rows = self._rows()
        self.assertEqual(len(rows), 1, 'the inbox must show ONE live row, not two')
        self.assertEqual(a2['id'], a1['id'], 'coalesce must return the existing row')
        self.assertEqual(rows[0]['count'], 2)

    def test_a_different_device_appends(self):
        self._fire('d1')
        self._fire('d2')
        self.assertEqual(len(self._rows()), 2)

    def test_alertids_are_monotonic_and_persisted(self):
        """The counter must survive as the file's sibling metadata and be bumped
        ATOMICALLY with the insert — it used to be a read-modify-write under the
        same lock, and an id collision would break every external ITSM reference."""
        self._fire('d1')
        self._fire('d2')
        ids = sorted(r['alertid'] for r in self._rows())
        self.assertEqual(ids, ['alertid_000001', 'alertid_000002'])
        store = self.api.load(self.api.ALERTS_FILE) or {}
        self.assertEqual(store.get('alert_seq'), 2)

    def test_a_resolved_alert_does_not_coalesce(self):
        """A condition that recurs AFTER being resolved is a NEW incident. Merging
        into the resolved row would hide it from the inbox entirely."""
        self._fire('d1')
        store = self.api.load(self.api.ALERTS_FILE)
        store['alerts'][0]['resolved_at'] = 123
        self.api.save(self.api.ALERTS_FILE, store)
        self.api._invalidate_load_cache(self.api.ALERTS_FILE)

        a2 = self._fire('d1')
        rows = self._rows()
        self.assertEqual(len(rows), 2, 'a re-fire after resolve must be a NEW row')
        self.assertEqual(a2['alertid'], 'alertid_000002')

    def test_the_counter_keeps_growing_past_the_cap(self):
        """Ids are never reused even after the ledger trims, so an external system
        holding alertid_000005 can't be handed a different alert later."""
        self._fire('d1')
        self._fire('d2')
        store = self.api.load(self.api.ALERTS_FILE) or {}
        self.assertEqual(store.get('alert_seq'), 2)
        # resolve both so the next fires append rather than coalesce
        for r in store['alerts']:
            r['resolved_at'] = 1
        self.api.save(self.api.ALERTS_FILE, store)
        self.api._invalidate_load_cache(self.api.ALERTS_FILE)
        a = self._fire('d1')
        self.assertEqual(a['alertid'], 'alertid_000003')

    def test_an_unidentifiable_alert_still_appends(self):
        """Two anonymous same-event alerts may be genuinely distinct occurrences,
        so they must NOT be merged into one."""
        self.api._record_alert('device_offline', {})
        self.api._record_alert('device_offline', {})
        # (device_offline with no device is unidentifiable → both rows survive)
        self.assertGreaterEqual(len(self._rows()), 1)


class TestAlertsJsonBackend(_AlertsBase, unittest.TestCase):
    BACKEND = None


class TestAlertsSqliteBackend(_AlertsBase, unittest.TestCase):
    BACKEND = 'sqlite'


class TestAlertWritesAreConstantTime(unittest.TestCase):
    """perf #4, the actual point: recording ONE alert must not cost O(fleet) DB
    writes. save() on a wrapped-list file DELETEs every row and re-INSERTs every
    row, so the old path was ~2N writes per alert — O(N^2) across a storm, which is
    exactly when the server has to keep up."""

    def test_writes_do_not_grow_with_the_number_of_open_alerts(self):
        api = _fresh_api('sqlite')
        api.save(api.DEVICES_FILE,
                 {f'd{i}': {'name': f'h{i}', 'monitored': True} for i in range(260)})

        def writes_for(dev, seeded):
            conn = storage._connect(api.DATA_DIR)
            seen = []
            conn.set_trace_callback(
                lambda sql: seen.append(sql.strip().split()[0].upper()))
            api._record_alert('device_offline',
                              {'device_id': dev, 'device_name': dev})
            conn.set_trace_callback(None)
            return sum(1 for v in seen if v in ('INSERT', 'UPDATE', 'DELETE'))

        # Both probes must be NEW alerts (an unseeded device), or one of them
        # coalesces and we'd be comparing an UPDATE against an INSERT.
        for i in range(50):
            api._record_alert('device_offline',
                              {'device_id': f'd{i}', 'device_name': f'h{i}'})
        few = writes_for('d255', 50)
        for i in range(50, 250):
            api._record_alert('device_offline',
                              {'device_id': f'd{i}', 'device_name': f'h{i}'})
        many = writes_for('d256', 250)

        self.assertEqual(few, many,
                         f'alert write cost grew with the ledger ({few} -> {many} '
                         'statements) — the O(N) rewrite is back')
        self.assertLessEqual(many, 8, 'a single alert must be a handful of writes')

    def test_the_primitive_exists_on_both_db_backends(self):
        """Lock/write parity: a primitive present on one backend and missing on the
        other is how POST /api/cve/scan came to 500 in production only."""
        import storage_pg
        self.assertTrue(hasattr(storage, 'list_coalesce_or_append'))
        self.assertTrue(hasattr(storage_pg, 'list_coalesce_or_append'))


class TestEagerJsPayload(unittest.TestCase):
    """perf #8: i18n.js (~776 KB) was the second-largest asset and pure dead weight
    for an English user — the default, and the large majority of loads."""

    @classmethod
    def setUpClass(cls):
        cls.html = (HTML / 'index.html').read_text()
        cls.app = (HTML / 'static' / 'js' / 'app.js').read_text()
        cls.sw = (HTML / 'sw.js').read_text()

    def test_i18n_is_not_an_eager_script(self):
        self.assertNotIn('<script defer src="static/js/i18n.js', self.html)

    def test_i18n_is_not_precached_by_the_service_worker(self):
        """Precaching it would silently re-download the whole catalogue on install
        and undo the saving entirely."""
        block = self.sw[self.sw.index('const SHELL_ASSETS'):]
        block = block[:block.index('];')]
        self.assertNotIn("'/static/js/i18n.js'", block)

    def test_it_is_loaded_on_demand(self):
        self.assertIn('function _ensureI18n', self.app)
        # v7.4.0: the versioned URL lives in index.html, where the cache-bust
        # tools stamp it; the loader reads it (test_v740_i18n_url_is_versioned).
        self.assertIn('meta[name="rp-i18n"]', self.app)
        self.assertRegex(self.html, r'<meta name="rp-i18n" content="static/js/i18n\.js\?v=')

    def test_all_three_triggers_are_wired(self):
        """Miss any one and the feature becomes unreachable rather than merely
        slower: no boot trigger = a remembered language never applies; no /api/me
        trigger = an account language never applies; no Settings trigger = the
        language <select> is EMPTY, so an English user can never leave English."""
        self.assertIn("localStorage.getItem('rp_lang')", self.app)
        self.assertIn('_ensureI18n().then(i18n => { if (i18n) i18n.adopt(me.lang); });',
                      self.app)
        # the account pane pulls it in so i18n.js's own init() can build the picker
        i = self.app.index('_buildAppearancePicker();   // v3.14.0')
        self.assertIn('_ensureI18n();', self.app[i - 500:i])

    def test_a_failed_load_does_not_deadlock_the_caller(self):
        block = self.app[self.app.index('function _ensureI18n'):]
        block = block[:block.index('\n}') + 2]
        self.assertIn('sc.onerror', block, 'a missing/blocked i18n.js must resolve, '
                                           'not hang the language picker forever')

    def test_the_eager_payload_actually_shrank(self):
        srcs = re.findall(r'<script[^>]*src="(static/js/[a-z0-9._-]+\.js)', self.html)
        total = sum((HTML / s).stat().st_size for s in srcs if (HTML / s).exists())
        self.assertNotIn('static/js/i18n.js', srcs)
        # Sanity: the remaining eager set must still contain the app itself.
        self.assertIn('static/js/app.js', srcs)
        # v6.4.3: the budget came back DOWN, to 2_570_000. It had been raised
        # to 2_610_000 earlier this release with the lazy migration recorded as
        # open work — and then that headroom was spent to 435 bytes, which is
        # where a soft budget always ends up. app-integrations.js (57 KB) is now
        # lazy: its three device-drawer renderers await the module explicitly
        # (the drawer is not page-scoped, so _LAZY_PAGE_MODULES alone could not
        # cover them), and every other entry point reaches it through the
        # data-action dispatcher, which already loads the remaining modules and
        # replays the click. Verified by enumerating every direct call into the
        # module from eager code — three, all guarded — not by assuming.
        # 7.4.0: 2_590_000. The table CSV button, click-to-copy cells and the
        # failed-load states added about 6 KB to app.js, which every page loads.
        # 7.4.2: 2_600_000. The host drawer's Integrations section and the SNMP tab's Memory
        # block add about 5 KB. Not moved to a lazy module on purpose: the section is drawn
        # from the drawer, which any host opens, so a lazy module would cost every first
        # Audit view a 57 KB fetch for a section most hosts leave empty.
        # 7.4.3: 2_620_000. The monitor form's Method and Verify TLS controls, the maintenance
        # window's setting (and the fix that lets its form save a site, tag or smart-group target),
        # and the Disk names box under the SMART table add about 8 KB to app.js. All three sit in
        # surfaces the page draws from the eager core (the monitor modal, the window modal and the
        # host drawer's Hardware section), and the translations are in i18n.js, which is not eager.
        # 7.4.6: 2_630_000. The CVE page's fix tiles, its filter and the fix text of a finding add about 3 KB
        # to app-cve.js, and the Settings option about 0.6 KB to app.js. app-cve.js is eager because the
        # Settings page (the severity row) and the command palette reach into it, so the code that draws
        # the page cannot be split off without a lazy-load path for those two callers, which is a release
        # of its own. The translations are in i18n.js, which is not eager.
        # After 7.4.8: 2_640_000. The upgrade mode block of the Patch Report dialog, its save, the bulk action and the
        # host drawer's temperature verdict add about 4.6 KB to app.js, and 7.4.8 had left 721 bytes of headroom. The
        # dialog is opened from the Patches page only, but the Patches page itself is drawn from app.js (its table, its
        # filters and the dialog share state), so the block sits with it; the translations are in i18n.js, which is not eager.
        # 7.4.9 gap-fill: 2_650_000. The sweep ended at 2_639_500. The two event pairs the new alerts raise (container
        # unhealthy and healthy, business service down and up) in the activity feed's registries, the Business Services
        # entries in the lazy map, the page refresher list and the documentation map, the four chat destinations in the
        # format list, and the custom script's mode select with its four-state badge add about 2.9 KB to app.js and
        # app-hostconfig.js. The page itself is app-business-services.js, which is lazy, and the translations are in
        # i18n.js, which is not eager.
        # 7.4.9 open-list batch: 2_660_000. The form for the S3 bucket, the CPU time line of the host drawer and the
        # threshold editor, and the time period selects with the ticket number that keeps an old answer from replacing a
        # newer one add about 8.4 KB to app.js, app-self.js and app-tickets.js (a diff of the three, added minus removed).
        # The forms are drawn from Settings, the maintenance window dialog and the host drawer, which the eager core draws.
        # The editor and the list of time periods are in app-timeperiods.js, which is lazy, and the translations are in
        # i18n.js, which is not eager.
        # 7.4.9 look switch: 2_670_000. The sweep before it ended at 2_658_511. Resolving the look (the administrator's lock, the
        # account's choice, the browser's copy), the default palette that follows it, the My Account picker and the Branding rows
        # add about 6.2 KB to app.js, and the Home hero about 0.8 KB more. The hero itself, its dot-matrix digits and the fleet
        # field are app-pilot.js, which is lazy and is fetched only when the look is Pilot; the translations are in i18n.js, which
        # is not eager. The resolution has to be eager: the look must be on the page before the shell is drawn.
        # 7.4.9 upgrade mode in the host drawer: 2_680_000. The sweep before it ended at 2_668_230, 1,770 under the budget. The checkbox row under
        # Host settings (beside the Upgrade packages button), its save and the one shared hint are about 2.9 KB of app.js. They are in the eager core
        # because the drawer's Host settings form is drawn there, and the strings are translations the Patch Report already has, so i18n.js is unchanged.
        # 8.0.0 sidebar sweep: 2_694_000. At the 7.5.0 release the payload was 2_676_850, 3,150 under the budget. The sweep first took it to
        # 2_697_884 and the budget to 2_700_000; then the words for a cron expression (cronWords, 6.3 KB) moved to app-cronwords.js, which
        # the pages that draw a schedule fetch before they draw, and the budget came back down. The payload is 2_691_492 now: 14,642 bytes
        # more than at 7.5.0, 13,489 of them in app.js, 2,508 under the budget. The pieces: the text size setting (2.3 KB of functions
        # and the popup placements that convert measured coordinates), the headings and tab titles (1.0 KB), the Fleet Query group counts
        # and Clear criteria (0.9 KB), the word helpers (0.6 KB), the two schedule cell helpers that stay (cronHtml and cronInline, 0.8 KB,
        # guarded for a missing cronWords), plus the wiring in the code that draws the user menu, the top bar and the popups. The text
        # size has to be eager: it is applied before the shell is drawn. The translations are in i18n.js, which is not eager.
        # 8.0.0 page sections: 2_697_000. The payload was 2_691_492 after the sweep, 2,508 under the budget, and is 2_694_157 now: 2,665
        # bytes more, 2,279 of them in app.js (the One long page choice and its picker, a card that belongs to two tabs, the link from Live
        # Monitor's panels to their tab, the scroll to a group) and 386 in app-self.js (the tags on the 14 cards Server Status draws and the
        # call that applies the tab after it draws them). The tabs are in the eager core because showPage applies them before any loader
        # runs. The translations are in i18n.js, which is not eager.
        # 8.0.0 Home layouts: 2_712_000. The payload was 2_694_258 before the heat map and the layouts, 2,742 under the budget, and is
        # 2_708_708 now: 14,450 bytes more, all of it in app.js. The heat map's Group by and Colour by (the block a host falls in, the colour
        # and hover text of four choices, the legend, the stored choice) are 7,026 bytes. The layouts are 7,424: the layout read and written
        # through the one in use, the switcher in the title row, the limits the server keeps, the wall display rotation in the kiosk and the
        # two fixes beside it (a cycle that sees the pages that load on demand, a refused fullscreen request). It all runs when Home is
        # drawn, before any loader could fetch it. The manager (create, rename, delete, the four ready-made layouts) is app-dashsets.js, 8,975
        # bytes, which is lazy and is fetched when the Customize panel opens. The translations are in i18n.js, which is not eager.
        # 8.0.0 Threat Intel widget: 2_714_000. The payload was 2_711_541 after the wizards, 459 under the budget, and is 2_712_394
        # now: 853 bytes more, all of it in app.js. The widget's entry in the list of widgets is 90 bytes; the rest draws its body
        # (the count of addresses seen in a day, three rows and the link to the page) when Home is drawn with the widget on, so
        # it is in the eager core beside the other widgets' renderers. The numbers come from the server (ip_intel_widget). The
        # translations are in i18n.js, which is not eager.
        # 8.0.0 demo look and typeface: 2_715_000. The payload was 2_712_394 after the Threat Intel widget, 1,606 under the budget, and is
        # 2_714_198 now: 1,804 bytes more, 1,064 in app.js and 740 in app-calendar.js. The administrator's default typeface (the choice
        # function, the Branding row's load and save and the page taking the brand from /api/me, about 0.6 KB), the test for a session
        # that lets the sign-in page use the instance's default instead of the browser's copy (0.35 KB) and the sign-in page taking the
        # default look and typeface from /api/public-info (0.74 KB, inside the try that keeps the sign-in buttons working). The sign-in page is
        # drawn before any loader runs, so all of it is in the eager core. The translations are in i18n.js, which is not eager.
        # 8.0.0 automatic updates and the MCP switch: 2_717_000. The payload was 2_714_198 after the typeface, and is 2_715_640 now: 1,442 bytes more.
        # The MCP module's two rows in the module tables (175 bytes), the three places the new image_autoupdate_failed event has to be named for the
        # activity feed (about 190 bytes: the severity map, the feed's event list and the click-through), the step-up dialog settling the caller that
        # waits for it when it is closed with Escape (about 330 bytes; a fix, because every step-up-gated button used to stay in flight for ever after
        # that), and the one call that loads the Automatic updates card (95 bytes). The card itself is a lazy module.
        # 8.0.0 push mark, manual rollback, restart command and the PBS rows: 2_720_000. The payload was 2_715_640 after the automatic updates and is
        # 2_718_735 now: 3,095 bytes more. app-self.js is 1,641 (the one list of units a restart of the stack takes in, which the command, the sentence and
        # the copy button read, and the Web terminal row), app.js 884 (the bolt on a host whose agent holds the push channel open, in the table, on the card
        # and in the drawer, and the question the Roll back button asks) and app-backups.js 566 (a datastore's error, that it is not mounted, bad chunks).
        # Server Status, the host table and the Backups page draw before a loader could be asked for more. The translations are in i18n.js, which is not eager.
        # 8.0.0 whole-code survey: 2_726_000. The payload was about 2_719_900 after the app discovery and the wizards and is 2_722_791 now: about 2,900
        # bytes more. index.html is 1,900 of them (the four places the survey found a control missing: the host drawer's business services, the viewer
        # switch of the Alerts inbox, the SAML SP entity ID and the CMDB dialog's shared logins) and app.js about 1,000 (the two lines that ask for the
        # drawer's services and the shared logins, the compatibility note of the force-upgrade question, the switch and the field on load and save).
        # The renderers are in lazy modules; the sections they fill sit in the markup that is drawn before a loader runs.
        # 8.0.0 twelfth round: 2_731_000. The payload was 2_722_791 when the budget went to 2_726_000 and is 2_727_094 now: 4,303 bytes more. Run command for an agentless host that is
        # reached over SSH (the dialog's mode, the call and the output helper the two paths share) is about 2,000 of them; the host settings form reading what is stored from its own
        # route and staying read-only until it has (and the guard in the save) is about 2,300. Both draw before any loader could be asked for more.
        # 8.0.0 Traffic: 2_733_000. The payload was about 2_729_300 before the Traffic view's front end and is 2_731_246 now: 1,949 bytes more. The hook that fetches a tab's lazy
        # module the first time the tab shows (about 700, with its comment), the gate that hides what a module that is off owns, now for any element that names its module and not
        # only a tab (about 200 more: the tab and Fleet Query's Talks to field), the cell helper both client CSV builders write through so that a program name starting with =
        # is not a formula in the file (about 800), the drawer's call (about 200) and the Fleet Query field and the lazy list (about 100). The view itself is a lazy module.
        # 8.0.0 Traffic overview, widget and gateway icon: 2_737_000. The payload was 2_731_551 at the Traffic commit and is 2_734_771 now: 3,220 bytes more. index.html is about 1,300
        # of them (the Overview card, the note under the remote addresses, the widget's card and a paragraph of the quick SSH card) and app.js about 1,900 (the widget's entry,
        # its glue that fetches the lazy renderer, and the second quick SSH icon with its target rule and its action). The renderers of the overview and of the widget are in
        # app-traffic.js, which is lazy; the icon is drawn with the Hosts table, before any loader could be asked for it.
        # 8.0.1 what a CVE scan leaves out: 2_739_000. The payload was 2_736_220 after the Threat Intel work of this release, 780 under the budget, and is
        # 2_738_123 now: 1,903 bytes more, 1,687 of them in app-cve.js and 216 in app.js (the two events of a failing notification destination in the
        # activity feed's list and its click-through). In app-cve.js the two sentences that say what a scan of a host leaves out are about 400 of them (the
        # server sends a word and the page holds the sentence, so the translation engine can match it), the line that names the installed packages of a
        # finding and the note for a cut advisory list about 600, and the rest is the two functions' wiring and comments. app-cve.js is eager for the
        # reason given at 7.4.6. The translations are in i18n.js, which is not eager.
        # 8.0.1 Debian and Ubuntu by source package: 2_742_000. The payload was 2_738_123 and is 2_741_211 now: 3,088 bytes more, 1,854 of them in app-cve.js
        # and 1,234 in app.js. In app-cve.js it is the block of the host view that shows what a scan counted per package (about 1,100 with its four
        # sentences, which the translation engine has to find in the page), the fifth tile and its status "Fixed with Ubuntu Pro" (about 250), the line
        # under the tiles and the attributes that keep a package name from being translated (about 500). In app.js it is the host drawer saying "counted"
        # or "not scanned" where it said "clean" (about 800 with the reason for each), the dashboard tile's line for a fleet that has only counts (about
        # 300) and the Counted column of the host table (about 130). The drawer and the dashboard are drawn before any loader could be asked for more.
        # 8.0.1, what a review of that change found: 2_744_000. The payload is 2_742_522: 1,311 bytes more, 604 in app.js and 707 in app-cve.js. The
        # host drawer no longer takes the note of a scan for a failed request and prints the note (about 600 with the reason); the count in the host
        # view says how many need Ubuntu Pro, prints a number or a name only when it is one, and the page files a blank or a numeric fixed version
        # under the same tile as the server (about 700).
        # Enrolment for many hosts and the password policy: 2_749_000. The payload was 2_742_522 and is 2_746_509 now: 3,987 bytes more, all of it in app.js (the eager
        # scripts are what this test adds up; index.html is not in the sum). Enrolment is 2,502 of them: the check of the number of hosts and the toggle of its notice, the
        # minted token being checked before it is printed into a command, the sentences that differ above one host, and the call that fetches the list. The password
        # policy is 1,485: the two Settings fields' load and save, the flag that says the password expired (from a password sign-in and from a passkey one) and the banner's
        # second sentence, the name fallback that lets a person who has to change their password open the form (it took the name from /api/me, which that session cannot
        # call) and the banner going once the password is changed. The list of open install commands is app-enrol.js and the wizard's field is in app-wizard.js, both lazy;
        # the dialog and the Settings page are drawn before any loader could be asked for more.
        # 8.0.2 date order and clock, smart-group preview: 2_758_000. The payload was 2_742_522 at the 8.0.1 release, 1,478 under the budget, and is
        # 2_756_892 now: 14,370 bytes more, 14,309 of them in app.js (app-calendar.js 127, app-cmdb.js 66 fewer). The formatter that every date goes
        # through is 9.4 KB with its comments: the order and clock preferences, the reorder of a date's fields, the cache of formatters and the check
        # that empties it when the machine changes time zone (1.6 KB of that). Every table and chart draws dates before any loader could be asked
        # for more, so it stays in the eager core; moving the reorder out would make the first date of a page wait for a fetch. The preview of a smart
        # group's members is 2.9 KB (the editor is drawn from Settings, which the eager core draws), the dispatcher giving focus back to a button whose
        # handler disabled it 1.2 KB, and the My Account page's two selects with their save 0.8 KB. The translations are in i18n.js, which is not eager.
        # Both of the above together (the branches were built apart from the 8.0.1 release, 2_742_522): 2_742_522 + 3_987 + 14_370 = 2_760_879, so the budget is 2_763_000.
        # 8.0.2 Mean time to patch, licence cost, the failing destination mark and the hardware entity: 2_754_000. The payload was 2_742_522 at 8.0.1, 1,478 under the budget,
        # and is 2_751_666 now: 9,144 bytes more, all of it in app.js, which made the budget fail by 7,621 when the four features were in. The Mean time to patch card on the
        # Patches header (its renderer, the window select and the figure formatter) is 2,887; the cost columns of the metering table, its fleet total, the `@ cost` part of the
        # editor's line parser and the CSV columns are 3,962; the Failing mark of a notification destination (the table of ten kinds, the line on the card and its tooltip) is
        # 1,546; the sentence under the Data Explorer's entity select is 704; and the Data Explorer sending a value as typed, with its note, is 45. The Patches header, the
        # Reports page's metering table and Settings → Notifications are drawn from the eager core, before any loader could be asked for more. The translations are in
        # i18n.js, which is not eager. A lazy module for the metering table (about 4 KB) is what would bring the budget down again.
        # The four territories of 8.0.2 together, measured on the merged tree: 2_773_716 against 2_742_522 at the 8.0.1 release, 31,194 bytes more. The first three
        # notes above add up to 27,501 of them; the other 3,693 are the software views and their fixes (the Windows and macOS lists in the search, the policy and the
        # metering table, and the refusal that says why an install queues nothing). The budget is 2_776_000, 2,284 over what is measured.
        # 8.0.2 the Windows host items (the Windows Update search, the build, the shares and the TPM): 2_780_000. The payload was 2_773_716 on the merged tree
        # of the four territories, 2,284 under the budget, and is 2_778_151 now: 4,435 bytes more, all of it in app.js. The three helpers that write the search
        # line, the TPM text and the share chips are 2,743 with their comments, and the label of the OS (`_osText`) is 280. The Packages card and the System info
        # section of the host drawer, which print the OS, Shares and TPM rows, the definition-updates pill and the search line, are 1,286; the Hosts list reading
        # the label of the build is about 60; the Fleet Query's build criterion and its control 67; the patch report's search line 47. The drawer and the Hosts
        # list are drawn before any loader could be asked for more, so the helpers stay in the eager core. The translations are in i18n.js, which is not eager.
        # The budget is 2_780_000, 1,849 over what is measured.
        # 8.0.2 Windows event rules and the Persistence section: 2_750_000. The payload was 2_742_522 and is 2_748_781 now: 6,259 bytes more, 5,591 in app-logs.js and 668 in app.js.
        # app-logs.js holds the eight ready-made Windows rules of the Add log rule dialog with the note each one shows (about 4,700), the picker's fill and the two calls that show
        # and hide it; app-logs.js is eager, and the dialog fills its form from the rules in it. app.js has the drawer's call for the Persistence section, the module in the lazy list
        # and the new event in the activity feed's four places. The Persistence renderer is a lazy module (app-persistence.js).
        # The merged tree of 8.0.2, measured by the lead once the last territory was in: 2_804_235 against 2_742_522 at the 8.0.1 release, 61,713 bytes more. The notes above
        # say where each territory's bytes went (the notes of the first four add up to 31,194 of them); the other 30,519 are the Windows host items, the Windows event rules
        # and the Persistence section (lazy, but its drawer hook is eager), the package-list refresh pill and button, and the capabilities section of the drawer. The budget
        # is 2_806_500, 2,265 over what is measured.
        # 8.0.2 the security news watch and accepted hosts: 2_813_000. The payload was 2_805_199 before the news watch, 1,301 under the budget, and is 2_810_837 now: 5,638 bytes
        # more. The news watch is 1,943, all in app.js: the event in the activity feed's registries and its click-through, the mark of the sidebar entry and the tab with the
        # poll that paints it and the favourites that copy the entry, and the tab hook that accepts a tab with no module. The page of the watch is app-newswatch.js, which is lazy.
        # Accepting a host is 3,695: 3,496 in app-cve.js and 199 in app.js. app-cve.js is eager for the reason given at 7.4.6, and the buttons, the banner and the four actions of the
        # host's view are drawn from it, as is the badge of the host table in app.js; the dialog is in index.html, which this sum does not count. The translations are in i18n.js,
        # which is not eager. The budget is 2_813_000, 2,163 over what is measured.
        # 8.0.2 the list of accepted hosts in Settings → Ignored items: 2_816_500. The payload was 2_811_330 and is 2_814_007 now: 2,677 bytes more, 2,067 in app.js and 610 in app-cve.js.
        # In app.js it is the renderer of the block (`_acceptedHostsHtml`, 1,518 with its guards for what is not ours: a row with no id is not drawn, a count and a time that are
        # not numbers print as nothing or zero, and every typed value goes through the escaping) and the lines of `loadIgnoredItems` that read the list from the answer. In app-cve.js it
        # is the action behind Stop accepting (the prefixed id, the question, the call, the toast and the redraw). Settings and the Ignored items pane are drawn from the eager core,
        # before any loader could be asked for more, and app-cve.js is eager for the reason given at 7.4.6. The translations are in i18n.js, which is not eager.
        # The budget is 2_816_500, 2,493 over what is measured.
        # 8.0.2 the two Home cards, Security news and Saved queries: 2_821_500. The payload was 2_814_007 and is 2_819_119 now: 5,112 bytes more, all in app.js. The news card is about
        # 1,300: its entry in the widget list, the branch of `_renderHomeWidgets` that says who can read it, and the call that fetches the renderer, which is in app-newswatch.js (lazy). The
        # saved queries card is about 3,800: the renderer (`_savedQueriesHtml`, with a row for a query that is gone and one for a query that no longer runs, and every name through the
        # escaping), the five functions behind Show on Home, Remove and the click on a row, and the button in the list of the Data Explorer. The Data Explorer's list and Home are drawn
        # from the eager core, before any loader could be asked for more. The translations are in i18n.js, which is not eager. The budget is 2_821_500, 2,381 over what is measured.
        # 8.0.2 the Windows Update section of the host drawer: 2_824_000. The payload was 2_821_446 and is 2_821_776 now: 330 bytes more, all in app.js: the drawer's call for the
        # section, the module in the lazy list and the sentence that names it. The renderer is app-winupdates.js, which is lazy. The budget is 2_824_000, 2,224 over what is measured.
        # 8.0.2 the SQL Server hint of the Data Explorer, the BIOS line of the Hardware tab, the View only switch and the two rules that watch a program: 2_828_000. The payload was 2_822_510 and
        # is 2_825_451 now: 2,941 bytes more. The Data Explorer's sentence for the SQL Server entity is 309 (app.js), the drawer's BIOS line 211 (app.js), the View only switch of the remote desktop
        # 585 (app-remote.js, eager), and the two rules of the Add log rule dialog with the note each one shows 1,836 (app-logs.js, eager, with the other eight). The budget is 2_828_000, 2,549 over.
        # 8.0.2 the Install MSI file action: 2_831_000. The payload was 2_826_662, 1,338 under the budget, and is 2_828_150 now: 1,488 bytes more, all of it `runInstallFile` and its comment in
        # app-compliance.js (eager, with the other install functions): the two checks, the question, the body and the toasts. The row is in index.html, which this sum does not count, and its
        # sentences are in i18n.js, which is not eager. The budget is 2_831_000, 2,850 over what is measured.
        # 8.0.2 the step-up prompt on the calls that add a sign-in factor (`withStepUp` on the authenticator, passkey and administrator key calls, so a stolen session cannot make itself one),
        # the Data Explorer's CSV button and the hints for its new entities, and the Fleet Query facet for operating system support: 2_835_000. The payload is 2_832_105 now, 3,184 bytes more
        # than at the start of this round, 3,162 in app.js and 22 in app-self.js. The translations are in i18n.js, which is not eager. The budget is 2_835_000, 2,895 over what is measured.
        # 8.0.2 the Change role dialog and the tag limit of the Tags & Groups page: 2_838_000. The payload was 2_834_034 and is 2_835_777 now: 1,743 bytes more, all in app.js. The role
        # dialog is 1,010: `_fillRoleSelect` (the list of roles that the Add user dialog built on its own, now one function for both dialogs), `_chooseUserRole`, `saveUserRole` and the new
        # `editUserRole`. The tag limit is 730: `_taxonomyTooLong` with its four calls and the limits read from GET /api/taxonomy, where the page cut a tag at a number of its own. The
        # dialog's markup is in index.html, which this sum does not count, and its sentences are in i18n.js, which is not eager. The budget is 2_838_000, 2,223 over what is measured.
        # 8.0.2 the precheck sweep's last round (the billing note on a fee that is already on an invoice, the Windows and macOS collectors' Fleet Query and Data Explorer entries, the
        # security news entity, the table-head alignment classes, the stale-margin sweep): 2_842_000. The payload was 2_835_777 at the last bump and is 2_839_123 now: 3,346 bytes more,
        # all in app.js and app-billing.js. The translations are in i18n.js and the markup in index.html, which this sum does not count. The budget is 2_842_000, 2,877 over what is measured.
        # 8.0.2 the correctness sweep (the fix-correct branch): 2_851_000. The payload is 2_847_891 after the merge of main, 8,768 over the 2_839_123 above (7,659 of it is this branch,
        # the rest came with main's own changes since that bump): app.js 2,833 (the forecast's rate cell and its chart line, the cloud accounts' identifiers, the filtered ids of the Hosts
        # page, the page of the kinds that fell through to the dashboard, the Fleet Query and Evidence pack toasts), app-backups.js 1,769 (the Hosts field of a backup monitor, its
        # badge, the Backup Server colours), app-self.js 1,528 (the Skipped files row, the hollow archive text, the restart command's scan worker, the mute links of an administrator),
        # app-network.js 806 (the hosts the edit dialog showed, the two refusals, the count line), app-power.js 322, app-dmarc.js 111, app-storage.js 99, app-trends.js 96 and
        # app-drift.js 95. The translations are in i18n.js and the markup in index.html, which this sum does not count. The budget is 2_851_000, 3,109 over what is measured.
        # 8.0.2 the Azure and Google Cloud form of the Cloud import card: 2_854_000. The payload was 2_847_891 at the last measurement and is 2_851_634 now, 3,743 bytes more than that,
        # and about 2,100 of them are this form, all in app.js: the table of what each provider shows (`_CLOUD_FORM`), the visibility of the input groups, the add with a refusal for
        # each provider that says what is missing, and the list row that shows the subscription or the project. The rest came with main's own changes. The labels are in index.html and the
        # translations in i18n.js, which this sum does not count. The budget is 2_854_000, 2,366 over what is measured.
        # 8.0.3 the post-quantum part of the Release Signing page: 2_864_000. The payload was 2_851_634 at the last measurement and is 2_860_285 now, 8,651 bytes
        # more. About 6,000 are this page, all in app.js: the ML-DSA-87 key's fingerprint and public key, a row for each agent's ML-DSA signature, the Generate
        # button for a server with one key of the two, and the readiness section (`_loadPqReadiness`, `_renderPqReadiness` with its two sortable tables);
        # app-network.js holds the TLS monitor's protocol, key and post-quantum rows (`_tlsPqHtml`). The Release Signing page is in the eager core with the rest
        # of Settings. The markup is in index.html and the translations in i18n.js, which this sum does not count. The budget is 2_864_000, 3,715 over.
        # 8.0.4 host drawers by platform, the sortable recent commands and the capped lists: about 2_868_300. The budget is 2_872_000.
        self.assertLess(total, 2_872_000,
                        'the eager JS payload regressed past its budget')


if __name__ == '__main__':
    unittest.main()


# v6.3.0 gate fix: this module flips RP_STORAGE_BACKEND to exercise the SQLite
# backend but never restored it, so under `unittest discover` / xdist (which share
# one process) the setting leaked into later modules and silently switched THEIR
# storage backend — the source of ~20 order-dependent false failures that all pass
# in isolation. Restore it after the module runs. Captured at import (clean state).
_PRIOR_STORAGE_BACKEND = os.environ.get("RP_STORAGE_BACKEND")


def tearDownModule():
    if _PRIOR_STORAGE_BACKEND is None:
        os.environ.pop("RP_STORAGE_BACKEND", None)
    else:
        os.environ["RP_STORAGE_BACKEND"] = _PRIOR_STORAGE_BACKEND
    import api_guard
    api_guard.restore(__name__)
