#!/usr/bin/env python3
"""8.0.2: a recurring fee is billed once for each customer and month.

Every worksheet appended the customer's active recurring fees, and an invoice only locked the hours it used. A second worksheet or invoice for the same customer and
month (more hours logged after the first invoice, a draft made twice) charged the customer for the fees again, and the guide documented that as "generate one invoice
for a customer and month".

A fee line now carries `fee` (what the fee is) and `fee_month` (the month the period ends in). The worksheet leaves out a fee that an invoice of the customer
(any status but void) already carries for that month and lists it; the invoice asks again under the invoices lock, so two invoices made at the same moment cannot
both carry it. A void invoice frees its fees. An invoice made before the lines carried the two keys blocks nothing.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-billing-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402
import billing  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


CFG = {'currency': 'EUR', 'default_rate': 100.0, 'default_vat': 0.0,
       'sites': {'s1': {'recurring': [
           {'id': 'f1', 'label': 'Backup service', 'kind': 'service', 'amount': 50.0, 'qty': 1, 'active': True},
           {'id': 'f2', 'label': 'Antivirus licences', 'kind': 'license', 'amount': 3.0, 'qty': 10, 'active': True},
           {'id': 'f3', 'label': 'Paused fee', 'kind': 'other', 'amount': 9.0, 'qty': 1, 'active': False}]}}}


def entry(i, date, hours=1.0, site='s1'):
    return {'id': 'e%d' % i, 'date': date, 'hours': hours, 'billable': True, 'site_id': site, 'user': 'alice'}


class TestThePureWorksheet(unittest.TestCase):

    def test_a_fee_carries_what_it_is_and_the_month_it_belongs_to(self):
        ws = billing.compute_worksheet(CFG, 's1', [], '2026-05-01', '2026-05-31')
        fees = [li for li in ws['line_items'] if li.get('fee')]
        self.assertEqual([li['label'] for li in fees], ['Backup service', 'Antivirus licences'], 'the paused fee is not billed')
        self.assertEqual({li['fee_month'] for li in fees}, {'2026-05'})
        self.assertEqual([li['fee'] for li in fees], ['id:f1', 'id:f2'])
        self.assertEqual(ws['fees_already_billed'], [])

    def test_a_fee_that_an_invoice_carries_for_the_month_is_left_out_and_listed(self):
        billed = {('2026-05', 'id:f1'): 'INV-00007'}
        ws = billing.compute_worksheet(CFG, 's1', [], '2026-05-01', '2026-05-31', billed=billed)
        self.assertEqual([li['label'] for li in ws['line_items']], ['Antivirus licences'])
        self.assertEqual(ws['fees_already_billed'], [{'label': 'Backup service', 'month': '2026-05', 'invoice': 'INV-00007'}])
        self.assertEqual(ws['subtotal'], 30.0)

    def test_the_next_month_is_a_new_month(self):
        billed = {('2026-05', 'id:f1'): 'INV-00007', ('2026-05', 'id:f2'): 'INV-00007'}
        ws = billing.compute_worksheet(CFG, 's1', [], '2026-06-01', '2026-06-30', billed=billed)
        self.assertEqual(len(ws['line_items']), 2)

    def test_a_period_with_no_dates_has_no_month_to_tell_apart_and_keeps_the_old_behaviour(self):
        ws = billing.compute_worksheet(CFG, 's1', [], '', '', billed={('2026-05', 'id:f1'): 'INV-00007'})
        self.assertEqual(len(ws['line_items']), 2)
        self.assertFalse(any(li.get('fee') for li in ws['line_items']))

    def test_the_month_is_the_one_the_period_ends_in(self):
        self.assertEqual(billing.fee_month('2026-04-15', '2026-05-14'), '2026-05')
        self.assertEqual(billing.fee_month('2026-04-15', ''), '2026-04')
        self.assertEqual(billing.fee_month('', ''), '')
        self.assertEqual(billing.fee_month('junk', '2026-5-1'), '')

    def test_a_fee_without_an_id_is_known_by_what_it_says(self):
        a = {'kind': 'service', 'label': 'Backup', 'amount': 50, 'qty': 1}
        self.assertEqual(billing.fee_key(a), billing.fee_key(dict(a)))
        self.assertNotEqual(billing.fee_key(a), billing.fee_key(dict(a, amount=51)))
        self.assertNotEqual(billing.fee_key(a), billing.fee_key(dict(a, label='Backups')))

    def test_only_an_invoice_that_is_not_void_and_belongs_to_the_customer_counts(self):
        line = {'kind': 'service', 'label': 'x', 'qty': 1, 'unit': 1, 'amount': 1, 'fee': 'id:f1', 'fee_month': '2026-05'}
        invoices = [
            {'site_id': 's1', 'status': 'void', 'number': 'INV-1', 'line_items': [line]},
            {'site_id': 's2', 'status': 'sent', 'number': 'INV-2', 'line_items': [line]},
            {'site_id': 's1', 'status': 'draft', 'number': 'INV-3', 'line_items': [dict(line, fee='id:f2')]},
            {'site_id': 's1', 'status': 'paid', 'number': 'INV-4', 'line_items': [{'kind': 'other', 'label': 'old line', 'qty': 1, 'unit': 1, 'amount': 1}]},
        ]
        self.assertEqual(billing.billed_fees(invoices, 's1'), {('2026-05', 'id:f2'): 'INV-3'})


class TestTheInvoiceAndTheWorksheet(RequestCase):

    def setUp(self):
        super().setUp()
        self.api.save(self.api.CONFIG_FILE, {'billing_enabled': True})
        self.api.save(self.api.SITES_FILE, {'s1': {'name': 'Acme'}, 's2': {'name': 'Globex'}})
        self.api.save(self.api.BILLING_FILE, CFG)
        self.entries([entry(1, '2026-05-10', 2.0)])

    def entries(self, rows):
        self.api.save(self.api.TIME_ENTRIES_FILE, {'entries': rows, 'seq': len(rows)})
        self.api._LOAD_CACHE.clear()

    def invoice(self, month='2026-05', site='s1'):
        return self.request('/api/invoices', 'POST', body={'site_id': site, 'month': month})

    def stored(self):
        self.api._LOAD_CACHE.clear()
        return (self.api.load(self.api.INVOICES_FILE) or {}).get('invoices') or []

    def worksheet(self, month='2026-05', site='s1'):
        status, data = self.request('/api/billing/worksheet', query='site=%s&month=%s' % (site, month))
        self.assertEqual(status, 200, data)
        return data['worksheet']

    def fee_labels(self, inv):
        return [li['label'] for li in inv['line_items'] if li.get('fee')]

    def test_the_first_invoice_carries_the_fees_and_says_which_month(self):
        status, data = self.invoice()
        self.assertEqual(status, 200, data)
        inv = self.stored()[0]
        self.assertEqual(self.fee_labels(inv), ['Backup service', 'Antivirus licences'])
        self.assertEqual({li['fee_month'] for li in inv['line_items'] if li.get('fee')}, {'2026-05'})

    def test_a_second_invoice_for_the_month_does_not_charge_the_fees_again(self):
        self.invoice()
        self.entries([entry(1, '2026-05-10', 2.0), entry(2, '2026-05-20', 1.0)])
        # entry 1 is locked by the first invoice; only the new hour is left
        rows = self.api.load(self.api.TIME_ENTRIES_FILE)['entries']
        rows[0].update(locked=True, invoice_id=self.stored()[0]['id'])
        self.api.save(self.api.TIME_ENTRIES_FILE, {'entries': rows, 'seq': 2})
        self.api._LOAD_CACHE.clear()
        status, data = self.invoice()
        self.assertEqual(status, 200, data)
        second = self.stored()[1]
        self.assertEqual(self.fee_labels(second), [], 'the customer was charged for the same fees twice in one month')
        self.assertEqual([li['kind'] for li in second['line_items']], ['hours'])
        self.assertEqual(second['total'], 100.0)

    def test_the_worksheet_says_what_it_left_out_and_on_which_invoice(self):
        self.invoice()
        number = self.stored()[0]['number']
        ws = self.worksheet()
        self.assertEqual([f['label'] for f in ws['fees_already_billed']], ['Backup service', 'Antivirus licences'])
        self.assertEqual({f['invoice'] for f in ws['fees_already_billed']}, {number})
        self.assertEqual([li for li in ws['line_items'] if li.get('fee')], [])

    def test_only_fees_left_means_nothing_to_invoice(self):
        self.invoice()
        status, data = self.invoice()          # the hours are locked now and the fees are on the first invoice
        self.assertEqual((status, data.get('error')), (400, 'nothing to invoice for this site/period'))
        self.assertEqual(len(self.stored()), 1)

    def test_voiding_the_invoice_frees_its_fees(self):
        self.invoice()
        first = self.stored()[0]
        status, data = self.request('/api/invoices/' + first['id'], 'POST', body={'status': 'void'})
        self.assertEqual(status, 200, data)
        ws = self.worksheet()
        self.assertEqual([li['label'] for li in ws['line_items'] if li.get('fee')], ['Backup service', 'Antivirus licences'])
        self.assertEqual(ws['fees_already_billed'], [])

    def test_another_month_and_another_customer_are_not_affected(self):
        self.invoice()
        self.entries([entry(1, '2026-05-10', 2.0, site='s1'), entry(3, '2026-06-03', 1.0, site='s1'), entry(4, '2026-05-12', 1.0, site='s2')])
        rows = self.api.load(self.api.TIME_ENTRIES_FILE)['entries']
        rows[0].update(locked=True, invoice_id='x')
        self.api.save(self.api.TIME_ENTRIES_FILE, {'entries': rows, 'seq': 4})
        self.api._LOAD_CACHE.clear()
        self.assertEqual(len([li for li in self.worksheet('2026-06')['line_items'] if li.get('fee')]), 2, 'June is a new month')
        self.api.save(self.api.BILLING_FILE, dict(CFG, sites=dict(CFG['sites'], s2=CFG['sites']['s1'])))
        self.api._LOAD_CACHE.clear()
        self.assertEqual(len([li for li in self.worksheet('2026-05', 's2')['line_items'] if li.get('fee')]), 2, 'the other customer has its own invoices')

    def test_two_invoices_made_at_the_same_moment_cannot_both_carry_the_fees(self):
        """The worksheet is computed before the invoices lock is taken. Plant the race: the first computation sees no invoice (as two requests would),
        so the only thing standing between the customer and a second charge is the check under the lock."""
        self.invoice()
        self.entries(self.api.load(self.api.TIME_ENTRIES_FILE)['entries'] + [entry(2, '2026-05-20', 1.0)])
        rows = self.api.load(self.api.TIME_ENTRIES_FILE)['entries']
        rows[0].update(locked=True, invoice_id='x')
        self.api.save(self.api.TIME_ENTRIES_FILE, {'entries': rows, 'seq': 2})
        self.api._LOAD_CACHE.clear()
        real = self.api.billing_mod.billed_fees
        calls = []

        def stale_first(invoices, site):
            calls.append(1)
            return {} if len(calls) == 1 else real(invoices, site)
        self.api.billing_mod.billed_fees = stale_first
        try:
            status, data = self.invoice()
        finally:
            self.api.billing_mod.billed_fees = real
        self.assertEqual(status, 200, data)
        self.assertEqual(len(calls), 2, 'the handler asked once before the lock and once under it')
        self.assertEqual(self.fee_labels(self.stored()[1]), [])

    def test_the_old_behaviour_is_the_control_without_the_guard(self):
        """What the tree did before: with nothing passed as `billed`, a worksheet carries every active fee, however many invoices exist."""
        ws = billing.compute_worksheet(CFG, 's1', [], '2026-05-01', '2026-05-31')
        self.assertEqual(len([li for li in ws['line_items'] if li.get('fee')]), 2)


class TestTheGuideAndThePage(unittest.TestCase):

    def test_the_guide_no_longer_says_every_worksheet_adds_the_fees_again(self):
        guide = (ROOT / 'docs' / 'time-billing.md').read_text(encoding='utf-8')
        self.assertNotIn("Every worksheet adds the\n   customer's active recurring fees again", guide)
        self.assertIn('A recurring fee goes on one', guide)

    def test_the_page_lists_the_fees_it_left_out_and_the_sentence_is_translated(self):
        js = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app-billing.js').read_text(encoding='utf-8')
        i18n = (ROOT / 'server' / 'html' / 'static' / 'js' / 'i18n.js').read_text(encoding='utf-8')
        self.assertIn('ws.fees_already_billed', js)
        self.assertIn('Recurring fees already on an invoice for this month are not added again:', js)
        self.assertIn('"Recurring fees already on an invoice for this month are not added again:": {', i18n)


if __name__ == '__main__':
    unittest.main()
