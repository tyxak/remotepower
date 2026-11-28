#!/usr/bin/env python3
"""8.0.2: deleting a ticket deletes the files that its messages carried.

The confirmation of the ticket page says "permanently", and `DELETE /api/tickets/<id>` removed the ticket from the store and left its attachments (the files of an e-mail that was filed as a message, the
ones a reply sent) in the attachment folder for good: nothing read them any more, nothing removed them, they counted against the folder's size limit, and a copy of the data folder or a backup carried them.
They go with the ticket now, and only the ticket's own: another ticket's files stay, a ticket that the caller may not see is not deleted (404) and keeps its files, and an attachment id that is not a stored
id (a path) names no file.
"""
import os
import sys
import tempfile
import unittest

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-tkattach-'))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import stores_support as S  # noqa: E402

setUpModule, tearDownModule = S.set_up_module, S.tear_down_module
api = S.api

A1, A2, B1 = 'a1' + 'c' * 30, 'a2' + 'd' * 30, 'b1' + 'e' * 30


class _Base(S.Case):
    STORES = S.Case.STORES + ('TICKETS_FILE',)

    def blob(self, aid):
        p = api._attach_blob_path(aid)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b'attachment ' + aid.encode())
        return p

    def setUp(self):
        super().setUp()
        self.paths = {aid: self.blob(aid) for aid in (A1, A2, B1)}
        api.save(api.TICKETS_FILE, {'tickets': [
            {'id': 'tk-1', 'number': 1, 'title': 'first', 'status': 'open', 'created': self.now, 'created_by': 'root',
             'messages': [{'at': self.now, 'author': 'x@example.com', 'body': 'see the file', 'attachments': [{'id': A1, 'filename': 'a.txt', 'size': 10}]},
                          {'at': self.now, 'author': 'root', 'body': 'two files', 'attachments': [{'id': A2, 'filename': 'b.txt', 'size': 10}, {'id': '../../etc/passwd'}]}]},
            {'id': 'tk-2', 'number': 2, 'title': 'second', 'status': 'open', 'created': self.now, 'created_by': 'root',
             'messages': [{'at': self.now, 'author': 'y@example.com', 'body': 'another', 'attachments': [{'id': B1, 'filename': 'c.txt', 'size': 10}]}]}]})
        api._LOAD_CACHE.clear()

    def left(self):
        return {aid: p.exists() for aid, p in self.paths.items()}


class TestDeletingATicketDeletesItsFiles(_Base):
    def test_the_files_of_the_ticket_go_and_the_others_stay(self):
        self.assertEqual(self.left(), {A1: True, A2: True, B1: True}, 'control: the files are there')
        st, body = S.call('DELETE', '/api/tickets/tk-1', token=self.admin)
        self.assertEqual(st, 200, body)
        self.assertEqual(self.left(), {A1: False, A2: False, B1: True})
        self.assertEqual([t['id'] for t in api.load(api.TICKETS_FILE)['tickets']], ['tk-2'])

    def test_an_unknown_ticket_deletes_nothing(self):
        st, _body = S.call('DELETE', '/api/tickets/tk-9', token=self.admin)
        self.assertEqual(st, 404)
        self.assertEqual(self.left(), {A1: True, A2: True, B1: True})

    def test_a_ticket_of_another_tenant_is_not_deleted_and_keeps_its_files(self):
        self.set_cfg(tenancy_enforced=True)
        api.save(api.TENANTS_FILE, {'acme': {'name': 'Acme', 'status': 'active', 'created': 1}})
        self.add_user('tina', 'admin', 'Passw0rd!-tina', tenant_id='acme')
        tok = self.sign_in('tina', 'Passw0rd!-tina')
        st, _body = S.call('DELETE', '/api/tickets/tk-1', token=tok)
        self.assertEqual(st, 404)
        self.assertEqual(self.left(), {A1: True, A2: True, B1: True})
        self.assertEqual(sorted(t['id'] for t in api.load(api.TICKETS_FILE)['tickets']), ['tk-1', 'tk-2'])

    def test_an_id_that_is_a_path_names_no_file(self):
        outside = os.path.join(tempfile.mkdtemp(prefix='rp-tkattach-out-'), 'passwd')
        with open(outside, 'w') as f:
            f.write('keep me')
        tickets = api.load(api.TICKETS_FILE)
        tickets['tickets'][0]['messages'][1]['attachments'].append({'id': outside})
        api.save(api.TICKETS_FILE, tickets)
        st, body = S.call('DELETE', '/api/tickets/tk-1', token=self.admin)
        self.assertEqual(st, 200, body)
        self.assertTrue(os.path.exists(outside))


if __name__ == '__main__':
    unittest.main()
