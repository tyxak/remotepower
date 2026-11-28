#!/usr/bin/env python3
"""8.0.2: the shipped nginx configs compress JavaScript whichever type the distribution's mime.types gives a .js file.

`gzip_types` lists the types nginx compresses, and the shipped configs named `application/javascript`. The mime.types of a recent nginx (the full list that follows the IANA registry:
Arch, the nginx.org packages, newer Debian) maps `js` to `text/javascript`, which was not in the list, so the 10 MB of JavaScript of the page (app.js is 2 MB, i18n.js 6.4 MB) went out as
it is: measured with the real nginx 1.30 and the shipped line, `Content-Type: text/javascript`, no `Content-Encoding`, `Content-Length: 1978281` for app.js, while the CSS beside it was compressed.

Two parts. The text check runs everywhere: every `gzip_types` line the repo ships names both types. The measurement runs the line of each shipped config through a real nginx
(RP_NGINX_BIN, or nginx on PATH; RP_NGINX_REQUIRE=1 makes a missing binary a failure) once with the new mapping and once with the old one, and asks for the file with
`Accept-Encoding: gzip`.
"""
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import nginx_rig  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SHIPPED = ['server/conf/remotepower.conf', 'docker/nginx-docker.conf', 'docker/nginx-docker-tls.conf']


def _gzip_types(rel):
    """The types of the first `gzip_types` line that is not a comment."""
    for line in (ROOT / rel).read_text(encoding='utf-8').splitlines():
        s = line.strip()
        if s.startswith('gzip_types') and not s.startswith('#'):
            return s.rstrip(';').split()[1:]
    return None


class TestEveryShippedLineNamesBothTypes(unittest.TestCase):
    def test_the_population_is_the_configs_that_enable_gzip(self):
        enabled = [p for p in list((ROOT / 'server' / 'conf').glob('*.conf')) + list((ROOT / 'docker').glob('*.conf'))
                   if re.search(r'^\s*gzip\s+on\s*;', p.read_text(encoding='utf-8'), re.M)]
        self.assertEqual(sorted(str(p.relative_to(ROOT)) for p in enabled), sorted(SHIPPED),
                         'a config that turns gzip on is not in SHIPPED (or the other way round)')

    def test_each_names_both_javascript_types_and_css(self):
        for rel in SHIPPED:
            with self.subTest(rel):
                types = _gzip_types(rel) or []
                self.assertTrue(types, 'no gzip_types line')
                for t in ('text/javascript', 'application/javascript', 'text/css'):
                    self.assertIn(t, types)


@unittest.skipUnless(nginx_rig.available(), nginx_rig.SKIP_REASON)
class TestARealNginxCompressesTheScript(unittest.TestCase):
    """The shipped line, with the type each generation of mime.types gives a .js file."""

    @staticmethod
    def _serve(gzip_types, js_type):
        if not nginx_rig.NGINX:
            raise AssertionError('RP_NGINX_REQUIRE=1 but no nginx binary was found')
        tmp = Path(tempfile.mkdtemp(prefix='rp-gzip-'))
        (tmp / 'www').mkdir()
        (tmp / 'www' / 'app.js').write_text('function f(){return "a repeated body";}\n' * 400, encoding='utf-8')
        port = nginx_rig.free_port()
        t = tmp
        (t / 'nginx.conf').write_text(f"""daemon off;
pid {t}/nginx.pid;
error_log {t}/error.log warn;
events {{ worker_connections 16; }}
http {{
    types {{ {js_type} js; text/css css; }}
    default_type application/octet-stream;
    access_log off;
    client_body_temp_path {t}/b; proxy_temp_path {t}/p; fastcgi_temp_path {t}/f; uwsgi_temp_path {t}/u; scgi_temp_path {t}/s;
    gzip on;
    gzip_types {' '.join(gzip_types)};
    server {{ listen 127.0.0.1:{port}; root {t}/www; }}
}}
""", encoding='utf-8')
        args = [nginx_rig.NGINX, '-c', str(t / 'nginx.conf'), '-p', str(t), '-e', str(t / 'error.log')]
        proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            for _ in range(100):
                try:
                    socket.create_connection(('127.0.0.1', port), 0.2).close()
                    break
                except OSError:
                    time.sleep(0.1)
            else:
                raise AssertionError('nginx did not start:\n' + (t / 'error.log').read_text())
            req = urllib.request.Request(f'http://127.0.0.1:{port}/app.js', headers={'Accept-Encoding': 'gzip'})
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.headers.get('Content-Type'), r.headers.get('Content-Encoding')
        finally:
            proc.terminate()
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                proc.kill()
            if proc.stderr:
                proc.stderr.close()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_a_script_is_compressed_under_either_mapping(self):
        for rel in SHIPPED:
            for js_type in ('text/javascript', 'application/javascript'):
                with self.subTest(config=rel, js_type=js_type):
                    ctype, enc = self._serve(_gzip_types(rel), js_type)
                    self.assertEqual(ctype, js_type, 'the rig did not give the script the type under test')
                    self.assertEqual(enc, 'gzip', f'{rel}: a .js file typed {js_type} is sent as it is')

    def test_the_control_the_old_line_leaves_the_new_mapping_uncompressed(self):
        old = ['text/css', 'application/javascript', 'application/json']
        ctype, enc = self._serve(old, 'text/javascript')
        self.assertEqual((ctype, enc), ('text/javascript', None), 'the control must fail the way the defect did, or the rig measures nothing')


if __name__ == '__main__':
    unittest.main()
