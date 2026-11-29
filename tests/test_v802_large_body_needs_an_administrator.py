#!/usr/bin/env python3
"""8.0.2: a request body over 2 MiB is read into memory only for a request that carries a session or a key (an administrator's, on the restore).

The shipped nginx files let a request body carry 2 MB on every route and 64 MB on one, `POST /api/backup/restore` (an archive is uploaded in the body). `wsgi._run_request` reads the whole
body into memory before the handler asks who is calling, so a caller with no sign-in, or with the session of a viewer, made a worker hold up to 64 MB for each request it sent: eight at once
took 400 MB of one worker, and the answer was a plain 401. The request is now looked at first. A body over `_PRE_AUTH_BODY_LIMIT` is read when

  * the route is the restore (the path as nginx matches it: slashes merged, dot segments resolved) and the token is that of the administrator of the installation (not a tenant's
    administrator, not a key limited to part of the fleet: the dispatcher refuses both),
  * the route is any other and the request carries a session or a key (an installation that raised the cap of its whole server has the same exposure on every route, and an operator's
    upload in the file manager is a signed-in request),
  * the request is the agent's own upload of a folder's archive (`POST /api/devices/<id>/files/archive-chunk`, up to the size of one piece), which carries the host's token in the body.

Any other caller is answered by the handler (401 or 403) without the body. The agent's piece is the one body over 2 MiB that a request with no token carries by design, so its limit is held
against the sizes that the agent and the server give it.

This file drives the real WSGI application (`tests/real_stack.py`) with a `wsgi.input` that counts what the application reads from it. The restore handler still asks for the fresh sign-in
itself: the body is read for an administrator's session without it, and the handler answers 401 `step_up_required` afterwards, as before.
"""
import math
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

RESTORE = '/api/backup/restore'
CHUNK = '/api/devices/web1/files/archive-chunk'

def probe(token, size, path=RESTORE, method='POST'):
    body = b'\x1f\x8b' + b'0' * (size - 2)
    stream = CountingStream(body)
    headers = {'X-Token': token} if token else {}
    r = client.open(path, method=method, input_stream=stream, content_length=len(body), content_type='application/gzip',
                    headers=headers, environ_overrides={'REMOTE_ADDR': '203.0.113.9'})
    try:
        js = r.get_json()
    except Exception:
        js = None
    return {'status': r.status_code, 'reads': stream.calls, 'error': (js or {}).get('error', '') if isinstance(js, dict) else '', 'code': (js or {}).get('code') if isinstance(js, dict) else None}

add_key('ADMINKEY', 'svc', role='admin')
add_key('VIEWKEY', 'view', role='viewer')
add_key('LIMKEY', 'svc', role='admin', scope={'type': 'groups', 'values': ['prod']})
MB = 1024 * 1024
BIG = 3 * MB
SMALL = 1 * MB

# the restore
out['anonymous_big'] = probe(None, BIG)
out['garbage_token_big'] = probe('not-a-token', BIG)
out['viewer_session_big'] = probe(SESS['vera'], BIG)
out['viewer_key_big'] = probe('VIEWKEY', BIG)
out['tenant_admin_big'] = probe(SESS['alice'], BIG)
out['limited_admin_key_big'] = probe('LIMKEY', BIG)
out['admin_session_big'] = probe(SESS['admin'], BIG)
out['admin_key_big'] = probe('ADMINKEY', BIG)
out['anonymous_small'] = probe(None, SMALL)
out['viewer_session_small'] = probe(SESS['vera'], SMALL)

# the same route written the other ways nginx maps to its location (its path is matched merged and resolved, and the application is handed it as it was written)
for tag, p in (('dot', '/api/backup/./restore'), ('dotdot', '/api/x/../backup/restore'), ('slash', '/api/backup/restore/'), ('double', '/api//backup/restore'),
               ('percent', '/api/backup/%72estore'), ('encodedslash', '/api/backup%2Frestore'), ('encodeddot', '/api/backup/%2e/restore'),
               ('v1', '/api/v1/backup/restore'), ('v1dot', '/api/v1/backup/./restore')):      # the versioned base URL is the same route (8.0.2, the third read)
    out['restore_%s_anonymous' % tag] = probe(None, BIG, p)
    out['restore_%s_viewer' % tag] = probe(SESS['vera'], BIG, p)
    out['restore_%s_admin' % tag] = probe(SESS['admin'], BIG, p)

# every other route
out['other_anonymous_big'] = probe(None, BIG, '/api/heartbeat')
out['other_garbage_token_big'] = probe('not-a-token', BIG, '/api/config')
out['other_viewer_big'] = probe(SESS['vera'], BIG, '/api/config')
out['other_viewer_key_big'] = probe('VIEWKEY', BIG, '/api/config')
out['other_tenant_admin_big'] = probe(SESS['alice'], BIG, '/api/config')
out['other_limited_admin_key_big'] = probe('LIMKEY', BIG, '/api/config')
out['other_anonymous_small'] = probe(None, SMALL, '/api/heartbeat')

# the agent's piece of a folder's archive
out['chunk_anonymous_piece'] = probe(None, 5 * MB + 700 * 1024, CHUNK)
out['chunk_anonymous_over'] = probe(None, 7 * MB, CHUNK)
out['chunk_get'] = probe(None, 5 * MB, CHUNK, 'GET')
out['chunk_nested_id'] = probe(None, 5 * MB, '/api/devices/a/b/files/archive-chunk')
out['chunk_other_suffix'] = probe(None, 5 * MB, '/api/devices/web1/files/archive-chunk-2')

# an installation whose nginx takes more than 2 MB on every route, for a sender with no session or key: RP_PRE_AUTH_BODY_LIMIT_MB
import os
os.environ['RP_PRE_AUTH_BODY_LIMIT_MB'] = '4'
out['knob_anonymous_3mb'] = probe(None, 3 * MB, '/api/heartbeat')
out['knob_anonymous_5mb'] = probe(None, 5 * MB, '/api/heartbeat')
out['knob_restore_anonymous_3mb'] = probe(None, 3 * MB)
out['knob_restore_viewer_3mb'] = probe(SESS['vera'], 3 * MB)
os.environ['RP_PRE_AUTH_BODY_LIMIT_MB'] = 'many'
out['knob_garbage_3mb'] = probe(None, 3 * MB, '/api/heartbeat')
os.environ['RP_PRE_AUTH_BODY_LIMIT_MB'] = '1'
out['knob_one_3mb'] = probe(None, 3 * MB, '/api/heartbeat')
del os.environ['RP_PRE_AUTH_BODY_LIMIT_MB']

# the line in the error log: one a minute, and a request cannot write a line of its own into it
import io as _io
import sys as _sys
_buf, _old = _io.StringIO(), _sys.stderr
_sys.stderr = _buf
try:
    wsgi._DROPPED['at'], wsgi._DROPPED['n'] = 0.0, 0
    wsgi._note_a_body_not_read({'PATH_INFO': '/api/x\nforged line'}, 3 * MB)
    wsgi._note_a_body_not_read({'PATH_INFO': '/api/y'}, 4 * MB)
finally:
    _sys.stderr = _old
out['log'] = _buf.getvalue()

# a failure of the check is a body that is not read, and what the check loaded is dropped (the control: asking who is calling does load something)
_was = wsgi._route_of
wsgi._route_of = lambda environ: 1 // 0
try:
    out['check_raises'] = wsgi._large_body_is_read({'PATH_INFO': '/api/x', 'REQUEST_METHOD': 'POST'}, 3 * MB)
finally:
    wsgi._route_of = _was
_env = {'PATH_INFO': '/api/x', 'REQUEST_METHOD': 'POST', 'HTTP_X_TOKEN': SESS['vera']}
api._LOAD_CACHE.clear()
wsgi._caller_of(_env)
out['cache_after_asking'] = len(api._LOAD_CACHE._d())
wsgi._large_body_is_read(_env, 3 * MB)
out['cache_after_check'] = len(api._LOAD_CACHE._d())

# the path as the module reads it
out['routes'] = {p:wsgi._route_of({'PATH_INFO': p}) for p in ('/api/backup/restore', '/api/backup/./restore', '/api/x/../backup/restore', '/api/backup/restore/', '/api//backup/restore', '//api/backup/restore', '/api/v1/backup/restore', '', '/')}
'''
MB = 1024 * 1024
BIG = 3 * MB
SMALL = 1 * MB
_CACHE = []


def _results():
    """One run of the driver for the whole module (seeding the stack takes seconds)."""
    if not _CACHE:
        _CACHE.append(real_stack.run(_DRIVER))
    return _CACHE[0]


def _grab(pattern, text, what):
    """The first group of `pattern` in `text`; a miss fails with what was looked for."""
    m = re.search(pattern, text, re.M)
    assert m is not None, 'not found: ' + what
    return m.group(1)


class TestALargeBodyIsReadOnlyForTheCallersThatMayCarryIt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = _results()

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

    def test_an_administrator_of_a_tenant_and_a_key_limited_to_part_of_the_fleet_are_refused_without_the_body_being_read(self):
        # the dispatcher answers both 403 (the restore belongs to the whole installation), so nothing they send is wanted
        for name in ('tenant_admin_big', 'limited_admin_key_big'):
            r = self.res[name]
            self.assertEqual(r['status'], 403, '%s: %r' % (name, r))
            self.assertEqual(r['reads'], [], '%s: an administrator that the restore refuses does not make the worker hold the archive (%r)' % (name, r))

    def test_the_body_is_read_for_the_operators_administrator_session_and_key(self):
        for name in ('admin_session_big', 'admin_key_big'):
            r = self.res[name]
            self.assertEqual(r['reads'], [BIG], '%s: the administrator of the installation can upload an archive, so the body is read (%r)' % (name, r))
        self.assertIn(self.res['admin_session_big']['status'], (401, 403), 'a session with no fresh sign-in is asked for it by the handler, after the body')
        self.assertEqual(self.res['admin_key_big']['status'], 403, 'an API key cannot step up and cannot restore')

    def test_a_body_that_nginx_gives_every_route_is_read_as_before(self):
        for name in ('anonymous_small', 'viewer_session_small', 'other_anonymous_small'):
            r = self.res[name]
            self.assertEqual(r['reads'], [SMALL], '%s: a body of 2 MB or less is read as it always was (%r)' % (name, r))
            self.assertIn(r['status'], (400, 401, 403))


class TestTheRestoreWrittenTheOtherWaysNginxMapsToItsLocation(unittest.TestCase):
    """nginx matches a location on the path with its slashes merged, its dot segments resolved and its percent escapes decoded, and hands the application the path as the client
    wrote it (no URI is given in `proxy_pass`). Measured with nginx 1.30.8 and the shipped locations file in front of a stand-in application: a body of 3 MB to `/api/backup/restore`,
    `/api/backup/./restore`, `/api//backup/restore`, `/api/x/../backup/restore`, `/api/backup/%72estore` and `/api/backup/restore?x=1` got the 64m of the restore location (200) and reached
    the application with the request line as written, while `/api/backup/restore/`, `/api/backup/Restore` and `/api/backup/restore;a=b` got the 2m of every other route (413)."""

    @classmethod
    def setUpClass(cls):
        cls.res = _results()

    def test_the_path_is_read_the_way_nginx_reads_it(self):
        for p, got in self.res['routes'].items():
            if p in ('', '/'):
                continue
            self.assertEqual(got, '/api/backup/restore', 'the route of %r' % p)
        self.assertEqual(self.res['routes'][''], '', 'no path, no route')

    def test_no_sign_in_and_a_viewer_get_no_body_read_for_any_of_them(self):
        for tag in ('dot', 'dotdot', 'slash', 'double', 'percent', 'encodedslash', 'encodeddot', 'v1', 'v1dot'):
            for who in ('anonymous', 'viewer'):
                r = self.res['restore_%s_%s' % (tag, who)]
                self.assertEqual(r['reads'], [], 'restore_%s_%s: %r' % (tag, who, r))

    def test_an_administrator_is_read_wherever_the_request_goes(self):
        # The variants that the application's router does not know answer 404 after the body: what matters here is who is read, and that is the same caller as above.
        for tag in ('dot', 'dotdot', 'slash', 'double', 'percent', 'encodedslash', 'encodeddot', 'v1', 'v1dot'):
            r = self.res['restore_%s_admin' % tag]
            self.assertEqual(r['reads'], [BIG], 'restore_%s_admin: %r' % (tag, r))


class TestEveryOtherRoute(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = _results()

    def test_a_caller_with_no_sign_in_gets_no_body_read_whatever_the_route(self):
        for name in ('other_anonymous_big', 'other_garbage_token_big'):
            r = self.res[name]
            self.assertEqual(r['reads'], [], '%s: nginx may be set to let more than 2 MB through, and the application does not take it from a caller who is nobody (%r)' % (name, r))
            self.assertIn(r['status'], (400, 401, 403), name)

    def test_a_signed_in_caller_is_read_as_before_on_a_route_that_is_not_the_restore(self):
        for name in ('other_viewer_big', 'other_viewer_key_big', 'other_tenant_admin_big', 'other_limited_admin_key_big'):
            r = self.res[name]
            self.assertEqual(r['reads'], [BIG], '%s: an operator that uploads a file in the file manager is signed in, whatever the role (%r)' % (name, r))


class TestTheAgentsOwnUploadOfAFoldersArchive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = _results()

    def test_a_piece_is_read_without_a_token_in_the_header(self):
        r = self.res['chunk_anonymous_piece']
        self.assertEqual(r['reads'], [5 * MB + 700 * 1024], 'the host sends its token in the body, so the piece is read to find it (%r)' % r)

    def test_a_body_over_one_piece_is_not(self):
        r = self.res['chunk_anonymous_over']
        self.assertEqual(r['reads'], [], 'a piece is at most %r bytes with its JSON, and a request of 7 MB is not one (%r)' % (6 * MB, r))

    def test_the_exception_is_this_one_route_and_this_one_method(self):
        for name in ('chunk_get', 'chunk_nested_id', 'chunk_other_suffix'):
            self.assertEqual(self.res[name]['reads'], [], '%s: %r' % (name, self.res[name]))


class TestTheCheckNeverRaisesAndLeavesNothingBehind(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = _results()

    def test_a_failure_of_the_check_is_a_body_that_is_not_read(self):
        self.assertIs(self.res['check_raises'], False)

    def test_what_the_check_loaded_to_find_out_who_is_calling_is_dropped(self):
        self.assertGreater(self.res['cache_after_asking'], 0, 'the control: asking who is calling reads the stores, so the next assertion can fail')
        self.assertEqual(self.res['cache_after_check'], 0, 'the request that follows starts with nothing left over from the check')


class TestTheLimitForACallerWhoIsNobodyCanBeRaisedByTheOperatorAndIsSaid(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = _results()

    def test_the_setting_widens_what_a_caller_with_no_header_may_send_on_a_route_that_is_not_the_restore(self):
        self.assertEqual(self.res['knob_anonymous_3mb']['reads'], [3 * MB], 'RP_PRE_AUTH_BODY_LIMIT_MB=4 admits a body of 3 MB from nobody')
        self.assertEqual(self.res['knob_anonymous_5mb']['reads'], [], 'and not one of 5 MB')

    def test_the_setting_does_not_open_the_restore(self):
        for name in ('knob_restore_anonymous_3mb', 'knob_restore_viewer_3mb'):
            self.assertEqual(self.res[name]['reads'], [], name)

    def test_a_setting_that_is_not_a_number_or_is_below_two_changes_nothing(self):
        for name in ('knob_garbage_3mb', 'knob_one_3mb'):
            self.assertEqual(self.res[name]['reads'], [], name)
            self.assertEqual(self.res[name]['status'], 403, '%s: the request is answered as any other, not with a server error (%r)' % (name, self.res[name]))

    def test_a_body_that_was_not_read_is_said_once_in_the_error_log_and_in_one_line(self):
        log = self.res['log']
        self.assertEqual(log.count('\n'), 1, 'one line for two requests in the same minute: %r' % log)
        self.assertIn('RP_PRE_AUTH_BODY_LIMIT_MB', log)
        self.assertIn('1 since the last line', log, 'the line counts the requests since the last one: the second request is counted in the next')
        self.assertNotIn('\nforged', log, 'the path of a request is one harmless token in the line')
        self.assertNotIn('forged line', log)


class TestTheLimitsAreTheOnesTheFilesGive(unittest.TestCase):
    def test_the_limit_in_the_wsgi_module_is_the_server_block_cap_of_the_shipped_nginx_files(self):
        src = (_ROOT / 'server' / 'cgi-bin' / 'wsgi.py').read_text(encoding='utf-8')
        mb = int(_grab(r'^_PRE_AUTH_BODY_LIMIT = (\d+) \* 1024 \* 1024', src, 'the constant in wsgi.py'))
        for f in ('server/conf/remotepower.conf', 'docker/nginx-docker.conf', 'docker/nginx-docker-tls.conf'):
            text = (_ROOT / f).read_text(encoding='utf-8')
            caps = re.findall(r'client_max_body_size\s+(\d+)m\s*;', text)
            self.assertTrue(caps, '%s caps the body of a request' % f)
            self.assertEqual({int(c) for c in caps}, {mb}, '%s: the cap every route but the restore has is the limit the app uses' % f)

    def test_the_restore_location_is_the_only_one_with_a_larger_body_and_it_keeps_a_short_idle_timeout(self):
        for f in ('server/conf/remotepower-locations.conf', 'docker/nginx-docker-locations.conf'):
            text = (_ROOT / f).read_text(encoding='utf-8')
            blocks = re.findall(r'location\s+(?:=\s+)?(\S+)\s*\{(.*?)\n\}', text, re.S)
            bigger = [(path, body) for path, body in blocks if re.search(r'client_max_body_size\s+(\d+)m', body) and int(_grab(r'client_max_body_size\s+(\d+)m', body, 'its cap')) > 2]
            self.assertEqual([path for path, _body in bigger], ['/api/backup/restore'], '%s: one route takes a body over 2m' % f)
            idle = int(_grab(r'client_body_timeout\s+(\d+)s', bigger[0][1], 'its idle timeout'))
            self.assertLessEqual(idle, 60, '%s: the idle gap between two reads of the upload (it was 120 s, which let a client hold the connection with a byte at a time)' % f)

    def test_the_restore_route_of_the_module_is_the_location_of_the_nginx_files(self):
        src = (_ROOT / 'server' / 'cgi-bin' / 'wsgi.py').read_text(encoding='utf-8')
        route = _grab(r"^_RESTORE_ROUTE = '([^']+)'", src, 'the restore route in wsgi.py')
        for f in ('server/conf/remotepower-locations.conf', 'docker/nginx-docker-locations.conf'):
            self.assertIn('location = %s ' % route, (_ROOT / f).read_text(encoding='utf-8'), f)

    def test_the_limit_of_a_piece_holds_the_piece_the_agent_sends_and_the_server_takes(self):
        wsgi_src = (_ROOT / 'server' / 'cgi-bin' / 'wsgi.py').read_text(encoding='utf-8')
        agent = (_ROOT / 'client' / 'remotepower-agent.py').read_text(encoding='utf-8')
        api_src = (_ROOT / 'server' / 'cgi-bin' / 'api.py').read_text(encoding='utf-8')
        limit = int(_grab(r'^_AGENT_CHUNK_BODY_LIMIT = (\d+) \* 1024 \* 1024', wsgi_src, 'the limit of a piece in wsgi.py')) * MB
        sent = int(_grab(r'^_FILE_ARCHIVE_CHUNK = (\d+) \* 1024 \* 1024', agent, 'the size of a piece in the agent')) * MB
        taken = int(_grab(r'^_FILE_ARCHIVE_CHUNK_MAX = (\d+) \* 1024 \* 1024', api_src, 'the size of a piece in api.py')) * MB
        self.assertEqual(sent, taken, 'the agent sends the size that the server takes')
        in_base64 = 4 * math.ceil(sent / 3)
        self.assertGreaterEqual(limit, in_base64 + 4096, 'a piece as base64 (%d bytes) and the JSON around it fit in the limit' % in_base64)
        self.assertLessEqual(limit, 2 * in_base64, 'and the limit is not a wider door than the piece needs')


if __name__ == '__main__':
    unittest.main()
