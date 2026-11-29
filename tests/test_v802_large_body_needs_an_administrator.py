#!/usr/bin/env python3
"""8.0.2: a request body over 2 MiB is read into memory only for an administrator.

The shipped nginx files let a request body carry 2 MB on every route and 64 MB on one, `POST /api/backup/restore` (an archive is uploaded in the body). `wsgi._run_request` reads the whole
body into memory before the handler asks who is calling, so a caller with no sign-in, or with the session of a viewer, made a worker hold up to 64 MB for each request it sent: eight at once
took 400 MB of one worker, and the answer was a plain 401. The request is now looked at first: a body over `_PRE_AUTH_BODY_LIMIT` is read only when the request's token is an administrator's, and
any other caller is answered by the handler (401 or 403) without it.

This file drives the real WSGI application (`tests/real_stack.py`) with a `wsgi.input` that counts what the application reads from it. The restore handler still asks for the fresh sign-in
itself: the body is read for an administrator's session without it, and the handler answers 401 `step_up_required` afterwards, as before.
"""
import pathlib
import re
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_ROOT = pathlib.Path(__file__).resolve().parent.parent

_DRIVER = r'''
import io

class CountingStream(io.BytesIO):
    """a wsgi.input that remembers every read() the application makes on it"""
    def __init__(self, data):
        super().__init__(data)
        self.calls = []
    def read(self, n=-1):
        self.calls.append(n)
        return super().read(n)

def probe(token, size):
    body = b'\x1f\x8b' + b'0' * (size - 2)
    stream = CountingStream(body)
    headers = {'X-Token': token} if token else {}
    r = client.open('/api/backup/restore', method='POST', input_stream=stream, content_length=len(body), content_type='application/gzip',
                    headers=headers, environ_overrides={'REMOTE_ADDR': '203.0.113.9'})
    try:
        js = r.get_json()
    except Exception:
        js = None
    return {'status': r.status_code, 'reads': stream.calls, 'error': (js or {}).get('error', '') if isinstance(js, dict) else '', 'code': (js or {}).get('code') if isinstance(js, dict) else None}

add_key('ADMINKEY', 'svc', role='admin')
add_key('VIEWKEY', 'view', role='viewer')
BIG = 3 * 1024 * 1024
SMALL = 1 * 1024 * 1024
out['anonymous_big'] = probe(None, BIG)
out['garbage_token_big'] = probe('not-a-token', BIG)
out['viewer_session_big'] = probe(SESS['vera'], BIG)
out['viewer_key_big'] = probe('VIEWKEY', BIG)
out['tenant_admin_big'] = probe(SESS['alice'], BIG)
out['admin_session_big'] = probe(SESS['admin'], BIG)
out['admin_key_big'] = probe('ADMINKEY', BIG)
out['anonymous_small'] = probe(None, SMALL)
out['viewer_session_small'] = probe(SESS['vera'], SMALL)
'''
BIG = 3 * 1024 * 1024
SMALL = 1 * 1024 * 1024


class TestALargeBodyIsReadForAnAdministratorOnly(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = real_stack.run(_DRIVER)

    def test_a_caller_with_no_sign_in_is_answered_without_the_body_being_read(self):
        for name in ('anonymous_big', 'garbage_token_big'):
            r = self.res[name]
            self.assertEqual(r['status'], 401, '%s: %r' % (name, r))
            self.assertEqual(r['reads'], [], '%s: the body must not be read for a caller who is nobody' % name)

    def test_a_viewer_and_a_viewers_key_are_refused_without_the_body_being_read(self):
        for name in ('viewer_session_big', 'viewer_key_big'):
            r = self.res[name]
            self.assertIn(r['status'], (401, 403), '%s: %r' % (name, r))
            self.assertEqual(r['reads'], [], '%s: a read-only account does not make the worker hold 64 MB' % name)

    def test_the_body_is_read_for_an_administrators_session_and_key(self):
        for name in ('admin_session_big', 'admin_key_big'):
            r = self.res[name]
            self.assertEqual(r['reads'], [BIG], '%s: an administrator can upload an archive, so the body is read (%r)' % (name, r))
        self.assertIn(self.res['admin_session_big']['status'], (401, 403), 'a session with no fresh sign-in is asked for it by the handler, after the body')
        self.assertEqual(self.res['admin_key_big']['status'], 403, 'an API key cannot step up and cannot restore')

    def test_a_body_that_nginx_gives_every_route_is_read_as_before(self):
        for name in ('anonymous_small', 'viewer_session_small'):
            r = self.res[name]
            self.assertEqual(r['reads'], [SMALL], '%s: a body of 2 MB or less is read as it always was (%r)' % (name, r))
            self.assertIn(r['status'], (401, 403))


class TestTheLimitIsTheOneNginxGivesEveryOtherRoute(unittest.TestCase):
    def test_the_limit_in_the_wsgi_module_is_the_server_block_cap_of_the_shipped_nginx_files(self):
        src = (_ROOT / 'server' / 'cgi-bin' / 'wsgi.py').read_text(encoding='utf-8')
        m = re.search(r'^_PRE_AUTH_BODY_LIMIT = (\d+) \* 1024 \* 1024', src, re.M)
        self.assertIsNotNone(m, 'the constant is in wsgi.py')
        mb = int(m.group(1))
        for f in ('server/conf/remotepower.conf', 'docker/nginx-docker.conf', 'docker/nginx-docker-tls.conf'):
            text = (_ROOT / f).read_text(encoding='utf-8')
            caps = re.findall(r'client_max_body_size\s+(\d+)m\s*;', text)
            self.assertTrue(caps, '%s caps the body of a request' % f)
            self.assertEqual({int(c) for c in caps}, {mb}, '%s: the cap every route but the restore has is the limit the app uses' % f)

    def test_the_restore_location_is_the_only_one_with_a_larger_body_and_it_keeps_a_short_idle_timeout(self):
        for f in ('server/conf/remotepower-locations.conf', 'docker/nginx-docker-locations.conf'):
            text = (_ROOT / f).read_text(encoding='utf-8')
            blocks = re.findall(r'location\s+(?:=\s+)?(\S+)\s*\{(.*?)\n\}', text, re.S)
            bigger = [(path, body) for path, body in blocks if re.search(r'client_max_body_size\s+(\d+)m', body) and int(re.search(r'client_max_body_size\s+(\d+)m', body).group(1)) > 2]
            self.assertEqual([p for p, _b in bigger], ['/api/backup/restore'], '%s: one route takes a body over 2m' % f)
            idle = int(re.search(r'client_body_timeout\s+(\d+)s', bigger[0][1]).group(1))
            self.assertLessEqual(idle, 60, '%s: the idle gap between two reads of the upload (it was 120 s, which let a client hold the connection with a byte at a time)' % f)


if __name__ == '__main__':
    unittest.main()
