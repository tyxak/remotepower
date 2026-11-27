#!/usr/bin/env python3
"""8.0.2: the configuration read off a host is masked by one helper, on the host and on the server.

The IaC Generator page said that sensitive environment variables and SSH keys are masked before they leave the host. Nothing was masked on the host. The server read each
string as one NAME=value and masked it when the name was a secret's, so a whole environment file or crontab (one string, judged by its first name), a YAML line, a
plain dict with a password in it, a URL with credentials and a private key all went to the AI provider, the stored record and the raw JSON download as they were.

`server/cgi-bin/secret_mask.py` is the one helper now. This module holds:
  * a marker secret in each shape (environment file, crontab, YAML, JSON, URL, private key, headers, command lines, tokens, SSH public key) and the same text without a
    secret, which must come out unchanged;
  * the Linux agent's copy of the helper, byte for byte, and what the agent sends from `run_iac_collection` for a host whose files hold the marker;
  * the server: the heartbeat's stored record, the payload and the request for the AI provider, and the host configuration export. The support bundle and the shareable
    export are checked as controls: neither carries the host's files.
Every marker is the word ZQmark and no real secret looks like it, so a leak is a substring search.
"""
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-iacmask-'))
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'server' / 'cgi-bin'))
sys.path.insert(0, str(ROOT / 'tests'))

import env_guard  # noqa: E402
import secret_mask as sm  # noqa: E402
from request_harness import RequestCase  # noqa: E402

M = 'ZQmark'
MASK = sm.SECRET_MASK
BEGIN, END = '# === BEGIN secret_mask', '# === END secret_mask ==='


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


# (shape, text with the marker in it, fragments of the text that are not secret and must survive)
SHAPES = [
    ('environment file',
     f'PATH=/usr/bin:/bin\nDB_PASSWORD={M}-env one two\nLANG=C.UTF-8\nexport API_TOKEN="{M}-export"\nSECRET_KEY_BASE={M}-base\n',
     ['PATH=/usr/bin:/bin', 'LANG=C.UTF-8', 'DB_PASSWORD=', 'API_TOKEN=']),
    ('a file whose first name is not a secret',
     f'HOME_DIR=/srv\nTIMEZONE=UTC\nAWS_SECRET_ACCESS_KEY={M}-aws\n',
     ['HOME_DIR=/srv', 'TIMEZONE=UTC']),
    ('crontab',
     f'MAILTO=ops@example.com\n*/5 * * * * root PGPASSWORD={M}-cron pg_dump -h db app > /var/backups/app.sql\n'
     f'0 3 * * * root /opt/backup.sh --token={M}-flag --verbose\n0 4 * * * root /opt/sync.sh --password {M}-space /srv\n'
     f'30 4 * * * root curl -u deploy:{M}-curl https://example.com/x\n',
     ['MAILTO=ops@example.com', 'pg_dump -h db app', '--verbose', '/srv', 'curl -u deploy:', 'https://example.com/x']),
    ('yaml',
     f'network:\n  version: 2\n  wifis:\n    wlan0:\n      access-points:\n        "Home":\n          password: "{M}-yaml pass"\n'
     f'api_key: {M}-yaml2\nservices:\n  - name: web\n    secret: {M}-list\n  - name: db\n',
     ['network:', 'version: 2', '"Home":', 'password:', 'name: web', 'name: db']),
    ('yaml block scalar',
     f'token: |\n  {M}-line1\n  {M}-line2\nnext: ok\n',
     ['token:', 'next: ok']),
    ('json text',
     f'{{"user": "bob", "password": "{M}-json", "nested": {{"api_key": "{M}-json2", "port": 22}}, "pin": 4321}}',
     ['"user": "bob"', '"port": 22']),
    ('url with credentials',
     f'deb https://alice:{M}-apt@repo.example.com/apt stable main\nhttps://{M}-tok@github.com/org/repo.git\n'
     f'postgres://app:{M}-pg%40x@db/app\nssh://git@host/x\n',
     ['repo.example.com/apt stable main', 'github.com/org/repo.git', '@db/app', 'ssh://git@host/x', 'alice:', 'app:']),
    ('private key block',
     f'before\n-----BEGIN OPENSSH PRIVATE KEY-----\n{M}-line1\n{M}-line2\n-----END OPENSSH PRIVATE KEY-----\nafter\n',
     ['before', 'after']),
    ('private key block cut off before its end line',
     f'x\n-----BEGIN RSA PRIVATE KEY-----\n{M}-cut',
     ['x']),
    ('private key inside one environment value',
     f'KEY=-----BEGIN PRIVATE KEY-----\\n{M}-esc\\n-----END PRIVATE KEY-----',
     ['KEY=']),
    ('authorization header',
     f"curl -H 'Authorization: Bearer {M}-bearer' https://x\nAuthorization: Basic {M}-basic\nX-Api-Key: {M}-xkey\n",
     ['curl -H', 'https://x', 'Authorization: Basic', 'X-Api-Key:']),
    ('well known tokens',
     f'a=ghp_{M}AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA b=xoxb-1234567890-{M}-abcdef c=glpat-{M}-0123456789abcdef',
     ['a=', ' b=', ' c=']),
    ('mount options',
     f'//nas/share /mnt cifs username=u,password={M}-fstab,uid=1000 0 0',
     ['//nas/share /mnt cifs username=u,password=']),
    ('network interfaces file',
     f'iface wlan0 inet dhcp\n    wpa-ssid Home\n    wpa-psk {M}-wpa\n',
     ['iface wlan0 inet dhcp', 'wpa-ssid Home', 'wpa-psk']),
    ('password of a command',
     f'sshpass -p {M}-sshpass ssh host\nmysql -u root -p{M}-mysql app\ndocker login -u deploy -p {M}-docker reg.example.com\n'
     f'redis-cli -a {M}-redis ping\nsmbclient -U user%{M}-smb //nas/x\nopenssl enc -aes256 -pass pass:{M}-ssl\n',
     ['ssh host', 'mysql -u root -p', ' app', 'reg.example.com', 'redis-cli -a', ' ping', '//nas/x', 'openssl enc -aes256']),
    ('systemd style environment line',
     f'Environment="DB_PASSWORD={M}-unit" "MODE=prod"\nExecStart=/usr/bin/app --api-key {M}-exec\n',
     ['Environment=', '"MODE=prod"', 'ExecStart=/usr/bin/app']),
]

# text that holds no secret and must come out as it went in (public material and ordinary configuration)
UNCHANGED = [
    'PATH=/usr/bin:/bin\nLANG=en_US.UTF-8\nEDITOR=vim\n',
    'gpgkey=https://example.com/RPM-GPG-KEY-example\ngpgcheck=1\nenabled=1\nbaseurl=https://repo.example.com/el9/\n',
    'Types: deb\nURIs: https://download.example.com/linux/debian\nSuites: bookworm\nSigned-By: /usr/share/keyrings/example-archive-keyring.gpg\n',
    'deb [signed-by=/usr/share/keyrings/example.gpg] https://download.example.com/linux/ubuntu jammy stable\n',
    'net.ipv4.ip_forward = 1\nvm.swappiness = 10\n',
    'Description=Web service for example\nWantedBy=multi-user.target\n',
    'ssh://git@github.com/org/repo.git\ngit@github.com:org/repo.git\nmailto:ops@example.com\n',
    '*/5 * * * * root /usr/local/bin/check --quiet --port 8080 > /dev/null\n',
    'Name: web01\nPort: 22\nStatus: running\n',
    'network:\n  version: 2\n  ethernets:\n    eth0:\n      dhcp4: true\n',
    '',
    'x',
]


class TestTheShapes(unittest.TestCase):

    def test_the_marker_is_gone_from_every_shape_and_the_rest_stays(self):
        for shape, text, keep in SHAPES:
            with self.subTest(shape=shape):
                out = sm.mask_secrets_in_text(text, ssh_keys=True)
                self.assertNotIn(M, out)
                self.assertIn(MASK, out)
                for fragment in keep:
                    self.assertIn(fragment, out)

    def test_masking_twice_changes_nothing(self):
        for shape, text, _keep in SHAPES:
            with self.subTest(shape=shape):
                once = sm.mask_secrets_in_text(text)
                self.assertEqual(sm.mask_secrets_in_text(once), once)

    def test_text_without_a_secret_is_returned_as_it_was(self):
        for text in UNCHANGED:
            with self.subTest(text=text[:40]):
                self.assertEqual(sm.mask_secrets_in_text(text), text)

    def test_not_text_is_returned_as_it_was(self):
        for value in (None, 5, 1.5, True, [], {}):
            self.assertIs(sm.mask_secrets_in_text(value), value)

    def test_the_value_goes_and_the_name_stays(self):
        out = sm.mask_secrets_in_text('DB_PASSWORD=hunter2\nMYSQL_PWD=x y z\n')
        self.assertEqual(out, f'DB_PASSWORD={MASK}\nMYSQL_PWD={MASK}\n')

    def test_a_secret_name_that_is_a_public_thing_is_kept(self):
        for name in ('gpgkey', 'signed-by', 'authorized_keys', 'public_key', 'key_type', 'keyring', 'ssh_keys', 'key_id', 'fingerprint'):
            self.assertFalse(sm._sm_secret_name(name), name)
        for name in ('password', 'PASSWD', 'db_password', 'MYSQL_PWD', 'api-key', 'API_KEY', 'Authorization', 'client_secret', 'tokens',
                     'ssh_private_key', 'private_key', 'psk', 'snmp_community', 'Cookie', 'x-auth-token'):
            self.assertTrue(sm._sm_secret_name(name), name)

    def test_an_aws_access_key_and_a_jwt_go(self):
        # the shapes that cannot hold the marker (an access key is upper case and digits only)
        text = 'k AKIAABCDEFGHIJKLMNOP j eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk z'
        out = sm.mask_secrets_in_text(text)
        self.assertEqual(out, f'k {MASK} j {MASK} z')

    def test_the_body_of_an_ssh_key_goes_and_its_type_options_and_comment_stay(self):
        line = f'command="/bin/true",no-pty ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{M}xxxxxxxxxxxxxxxxxxxxxxxx alice@laptop'
        out = sm.mask_secrets_in_text(line)
        self.assertNotIn(M, out)
        self.assertEqual(out, f'command="/bin/true",no-pty ssh-ed25519 {MASK} alice@laptop')

    def test_the_body_of_an_ssh_key_is_kept_when_the_caller_asks(self):
        line = f'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQ{M}xxxxxxxxxxxxxxxxxxxxxxxx bob@host'
        self.assertEqual(sm.mask_secrets_in_text(line, ssh_keys=False), line)
        self.assertNotEqual(sm.mask_secrets_in_text(line, ssh_keys=True), line)

    def test_a_private_key_goes_even_when_ssh_keys_are_kept(self):
        text = f'-----BEGIN PRIVATE KEY-----\n{M}\n-----END PRIVATE KEY-----'
        self.assertEqual(sm.mask_secrets_in_text(text, ssh_keys=False), MASK)


class TestTheTree(unittest.TestCase):

    def container(self):
        return {'Config': {'Env': ['A=1', f'DB_PASSWORD={M}-envlist', f'URL=postgres://u:{M}-listurl@h/d', 'LANG=C'],
                           'Cmd': ['mysqld', '--password', f'{M}-cmdnext', '--port', '3306', f'--token={M}-cmdeq'],
                           'Labels': {'x.api_key': f'{M}-label', 'plain': 'v'}},
                'HostConfig': {'Binds': ['/etc/ssl/private:/certs:ro'], 'PidsLimit': 0}}

    def test_a_container_listing_is_masked_at_every_place(self):
        out = sm.mask_secrets_in_tree({'docker': [self.container()]})
        self.assertNotIn(M, json.dumps(out))
        cfg = out['docker'][0]['Config']
        self.assertEqual(cfg['Env'][0], 'A=1')
        self.assertEqual(cfg['Env'][3], 'LANG=C')
        self.assertEqual(cfg['Cmd'][:3], ['mysqld', '--password', MASK])
        self.assertEqual(cfg['Cmd'][3:5], ['--port', '3306'])
        self.assertEqual(cfg['Labels']['plain'], 'v')
        self.assertEqual(out['docker'][0]['HostConfig'], {'Binds': ['/etc/ssl/private:/certs:ro'], 'PidsLimit': 0})

    def test_every_value_under_a_secret_key_goes_and_the_shape_stays(self):
        tree = {'secret': {'a': f'{M}-1', 'b': [f'{M}-2', 3, True, None, ''], 'c': {'d': f'{M}-4'}}, 'password': f'{M}-5', 'pin_token': 4321,
                'password_set': True, 'n': 3, 'name': 'web01'}
        out = sm.mask_secrets_in_tree(tree)
        self.assertNotIn(M, json.dumps(out))
        self.assertEqual(out['secret'], {'a': MASK, 'b': [MASK, MASK, True, None, ''], 'c': {'d': MASK}})
        self.assertEqual((out['password'], out['pin_token']), (MASK, MASK))
        self.assertEqual((out['password_set'], out['n'], out['name']), (True, 3, 'web01'))

    def test_the_input_is_not_changed(self):
        tree = {'a': {'password': f'{M}-x'}, 'b': [f'K_TOKEN={M}-y']}
        before = json.dumps(tree)
        sm.mask_secrets_in_tree(tree)
        self.assertEqual(json.dumps(tree), before)

    def test_the_lines_of_the_ssh_category_keep_their_shape(self):
        data = {'ssh_keys': {'authorized_keys': {'root': [f'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{M}xxxxxxxxxxxxxxxxxxxxxxxx root@h']}}}
        out = sm.mask_secrets_in_tree(data)
        self.assertEqual(out, {'ssh_keys': {'authorized_keys': {'root': [f'ssh-ed25519 {MASK} root@h']}}})
        kept = sm.mask_secrets_in_tree(data, ssh_keys=False)
        self.assertEqual(kept, data)

    def test_a_node_nested_deeper_than_fifty_levels_is_withheld(self):
        node = {'leaf': f'PASSWORD={M}-deep'}
        for _ in range(80):
            node = {'n': node}
        out = json.dumps(sm.mask_secrets_in_tree(node))
        self.assertNotIn(M, out)
        self.assertIn(MASK, out)

    def test_a_non_string_key_does_not_break_it(self):
        out = sm.mask_secrets_in_tree({1: 'a', ('t',): 'b', None: f'K={M}'})
        self.assertEqual(out[1], 'a')

    def test_long_hostile_inputs_stay_fast(self):
        inputs = ['a' * 300_000, '-' * 300_000, '--password ' * 30_000, 'password: ' * 30_000, 'password: x\n' * 25_000, 'mysql ' * 50_000, 'sshpass ' * 40_000,
                  'KEY=' * 80_000, '-----BEGIN PRIVATE KEY-----' * 10_000, '-----BEGIN ' + 'A ' * 60_000, 'https://' * 40_000, 'Authorization: ' * 20_000,
                  '"password":' * 30_000, 'ssh-rsa ' * 40_000, 'key' + 'a' * 300_000, '=' * 300_000, '-u ' * 100_000, 'Bearer ' * 40_000]
        started = time.time()
        for text in inputs:
            t0 = time.time()
            sm.mask_secrets_in_text(text)
            self.assertLess(time.time() - t0, 5.0, text[:30])
        self.assertLess(time.time() - started, 30.0)


class TestTheAgentsCopy(unittest.TestCase):

    @staticmethod
    def block(path):
        text = Path(path).read_text()
        self_ok = text.count(BEGIN) == 1 and text.count(END) == 1
        assert self_ok, f'{path}: the BEGIN and END lines of the block must each appear once'
        return text[text.index(BEGIN):text.index(END) + len(END)]

    def test_the_agent_carries_the_server_block_byte_for_byte(self):
        server = self.block(ROOT / 'server' / 'cgi-bin' / 'secret_mask.py')
        for name in ('remotepower-agent.py', 'remotepower-agent'):
            with self.subTest(agent=name):
                self.assertEqual(self.block(ROOT / 'client' / name), server)

    def test_the_agents_copy_masks_the_same_way(self):
        ns = {}
        exec(compile('import re\n' + self.block(ROOT / 'client' / 'remotepower-agent.py'), 'agent-block', 'exec'), ns)
        for shape, text, _keep in SHAPES:
            with self.subTest(shape=shape):
                self.assertEqual(ns['mask_secrets_in_text'](text), sm.mask_secrets_in_text(text))
                self.assertEqual(ns['mask_secrets_in_text'](text, False), sm.mask_secrets_in_text(text, False))
        tree = TestTheTree().container()
        self.assertEqual(ns['mask_secrets_in_tree'](tree), sm.mask_secrets_in_tree(tree))

    def test_only_the_linux_agent_collects_and_only_it_carries_the_block(self):
        for name in ('remotepower-agent-win.py', 'remotepower-agent-mac.py'):
            self.assertNotIn(BEGIN, (ROOT / 'client' / name).read_text(), name)
            self.assertNotIn('run_iac_collection', (ROOT / 'client' / name).read_text(), name)


def _load_agent():
    loader = importlib.machinery.SourceFileLoader('agent_v802_iacmask', str(ROOT / 'client' / 'remotepower-agent.py'))
    spec = importlib.util.spec_from_loader('agent_v802_iacmask', loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestTheAgentMasksWhereItCollects(unittest.TestCase):

    CATEGORIES = ['os_identity', 'users', 'ssh_keys', 'network', 'containers', 'repos', 'cron', 'env', 'kmod', 'sysctl', 'fstab']

    def setUp(self):
        self.agent = _load_agent()
        self.root = Path(tempfile.mkdtemp(prefix='rp-iac-root-'))
        files = {
            'etc/os-release': 'ID=debian\nPRETTY_NAME="Debian 12"\n',
            'etc/passwd': 'root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\n',
            'etc/environment': f'PATH=/usr/bin\nDB_PASSWORD={M}-env\n',
            'etc/profile.d/app.sh': f'export API_TOKEN="{M}-profile"\nexport MODE=prod\n',
            'etc/crontab': f'MAILTO=root\n*/5 * * * * root PGPASSWORD={M}-cron pg_dump app\n',
            'etc/netplan/01-net.yaml': f'network:\n  wifis:\n    wlan0:\n      access-points:\n        "Home":\n          password: "{M}-netplan"\n',
            'etc/network/interfaces': f'iface wlan0 inet dhcp\n    wpa-psk {M}-wpa\n',
            'etc/apt/sources.list': f'deb https://deploy:{M}-apt@repo.example.com/apt stable main\n',
            'etc/modprobe.d/x.conf': f'options foo token={M}-kmod\n',
            'etc/sysctl.conf': f'vm.swappiness = 10\nnet.x.secret = {M}-sysctl\n',
            'etc/fstab': f'//nas/share /mnt cifs username=u,password={M}-fstab,uid=1000 0 0\n',
        }
        for rel, text in files.items():
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        inspect = [{'Id': 'abc', 'Config': {'Env': ['MODE=prod', f'DB_PASSWORD={M}-inspect', f'DSN=mysql://u:{M}-dsn@db/x'],
                                            'Cmd': ['app', '--api-key', f'{M}-cmd']}}]

        def run(cmd, timeout=10):
            if cmd[:3] == ['docker', 'inspect', 'abc']:
                return 0, json.dumps(inspect)
            if cmd[:3] == ['docker', 'ps', '-aq']:
                return 0, 'abc\n'
            if cmd[:3] == ['crontab', '-u', 'root']:
                return 0, f'0 1 * * * /opt/x --password {M}-usercron\n'
            if cmd[:3] == ['ip', '-j', 'addr']:
                return 0, '[]'
            if cmd[:3] == ['ip', '-j', 'route']:
                return 0, '[]'
            return 1, ''

        patches = [
            # like the real host_path: a path that is already under the host root passes through
            mock.patch.object(self.agent, 'host_path', lambda p: str(p) if str(p).startswith(str(self.root)) else str(self.root / str(p).lstrip('/'))),
            mock.patch.object(self.agent, 'unhost_path', lambda p: '/' + os.path.relpath(p, self.root)),
            mock.patch.object(self.agent, '_safe_run', run),
            mock.patch.object(self.agent.shutil, 'which', lambda name: '/usr/bin/docker' if name == 'docker' else None),
            mock.patch.object(self.agent, '_read_account_keyfile',
                              lambda home, uid: f'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{M}xxxxxxxxxxxxxxxxxxxxxxxx root@host\n'),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def test_nothing_the_agent_sends_holds_the_marker(self):
        result = self.agent.run_iac_collection(self.CATEGORIES)
        self.assertEqual(sorted(result), sorted(self.CATEGORIES))
        for key, value in result.items():
            self.assertNotIn('_collection_error', value, key)
        self.assertNotIn(M, json.dumps(result))

    def test_what_is_not_secret_is_still_sent(self):
        result = self.agent.run_iac_collection(self.CATEGORIES)
        env = result['env']['environment_files']
        self.assertIn('PATH=/usr/bin', env['/etc/environment'])
        self.assertIn('DB_PASSWORD=' + MASK, env['/etc/environment'])
        self.assertIn('export MODE=prod', env['/etc/profile.d/app.sh'])
        self.assertIn('MAILTO=root', result['cron']['system_cron_files']['/etc/crontab'])
        self.assertIn('pg_dump app', result['cron']['system_cron_files']['/etc/crontab'])
        self.assertEqual(result['cron']['user_crontabs']['root'], f'0 1 * * * /opt/x --password {MASK}\n')
        self.assertIn('repo.example.com/apt stable main', result['repos']['repos']['/etc/apt/sources.list'])
        self.assertIn('vm.swappiness = 10', result['sysctl']['sysctl_files']['/etc/sysctl.conf'])
        container = result['containers']['docker'][0]
        self.assertEqual(container['Config']['Env'][0], 'MODE=prod')
        self.assertEqual(container['Config']['Cmd'], ['app', '--api-key', MASK])
        self.assertEqual(result['ssh_keys']['authorized_keys']['root'], [f'ssh-ed25519 {MASK} root@host'])

    def test_what_every_collector_returns_is_masked_whatever_it_returns(self):
        # the population is the agent's own table of collectors (17), which must be the server's list of agent categories
        self.assertEqual(len(self.agent.IAC_COLLECTORS), 17)
        leaky = {key: (lambda: {'files': {'/x': f'API_TOKEN={M}-a'}, 'rows': [f'PASSWORD={M}-b'], 'password': f'{M}-c'}) for key in self.agent.IAC_COLLECTORS}
        with mock.patch.dict(self.agent.IAC_COLLECTORS, leaky):
            result = self.agent.run_iac_collection(sorted(leaky))
        self.assertEqual(sorted(result), sorted(leaky))
        self.assertNotIn(M, json.dumps(result))
        self.assertTrue(all(v['password'] == MASK for v in result.values()))

    def test_the_agents_categories_are_the_servers(self):
        src = (ROOT / 'server' / 'cgi-bin' / 'api.py').read_text()
        block = src[src.index('_IAC_AGENT_CATEGORIES  = {'):]
        names = set(re.findall(r"'([a-z_]+)'", block[:block.index('}')]))
        self.assertEqual(names, set(self.agent.IAC_COLLECTORS))


class TestTheServer(RequestCase):

    RAW = {
        'env': {'environment_files': {'/etc/environment': f'PATH=/usr/bin\nDB_PASSWORD={M}-env\n'}},
        'cron': {'system_cron_files': {'/etc/crontab': f'MAILTO=root\n*/5 * * * * root PGPASSWORD={M}-cron pg_dump app\n'}, 'user_crontabs': {}},
        'containers': {'docker': [{'Config': {'Env': [f'DB_PASSWORD={M}-box'], 'Cmd': ['app', '--token', f'{M}-cmd'],
                                              'Labels': {'x.password': f'{M}-label'}}}], 'podman': []},
        'network': {'config_files': {'/etc/netplan/01.yaml': f'network:\n  wifis:\n    w:\n      password: "{M}-np"\n'}, 'addresses': [], 'routes': []},
        'repos': {'repos': {'/etc/apt/sources.list': f'deb https://u:{M}-apt@repo.example.com/ stable main\n'}},
        'ssh_keys': {'authorized_keys': {'root': [f'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{M}xxxxxxxxxxxxxxxxxxxxxxxx root@h']}},
        'packages': {'manager': 'apt', 'packages': [{'name': 'openssh-server', 'version': '1:9.2'}]},
    }

    def setUp(self):
        super().setUp()
        self.token = 'iac-token-' + 'a' * 30
        self.put(devices={'h1': {'id': 'h1', 'name': 'web01', 'os': 'Debian 12', 'token_hash': self.api._hash_device_token(self.token),
                                 'last_seen': int(time.time()), 'iac_pending': {'req-1': int(time.time())}}},
                 ai={'enabled': True})

    def stored(self, rid):
        self.api._LOAD_CACHE.clear()
        return self.api.load(self.api.IAC_COLLECTION_DIR / f'{rid}.json') or {}

    def store_raw(self, rid='raw-1'):
        """A record as an agent that masks nothing left it before 8.0.2."""
        self.api.IAC_COLLECTION_DIR.mkdir(parents=True, exist_ok=True)
        self.api.save(self.api.IAC_COLLECTION_DIR / f'{rid}.json', {
            'request_id': rid, 'device_id': 'h1', 'collected_at': int(time.time()), 'categories': sorted(self.RAW), 'data': json.loads(json.dumps(self.RAW)), 'error': None})
        self.api._LOAD_CACHE.clear()
        return rid

    def beat(self, rid='req-1', data=None):
        return self.request('/api/heartbeat', 'POST', body={
            'device_id': 'h1', 'token': self.token, 'os': 'Debian 12', 'version': '8.0.2',
            'iac_data': {'request_id': rid, 'categories': sorted(self.RAW), 'data': data if data is not None else self.RAW}})

    def test_the_record_a_heartbeat_stores_holds_no_marker(self):
        status, _ = self.beat()
        self.assertEqual(status, 200)
        record = self.stored('req-1')
        self.assertTrue(record, 'the control: the answer to the request was kept')
        self.assertNotIn(M, json.dumps(record))
        self.assertEqual(record['data']['packages'], self.RAW['packages'])
        self.assertIn('PATH=/usr/bin', record['data']['env']['environment_files']['/etc/environment'])

    def test_the_payload_of_a_record_an_older_agent_left_holds_no_marker(self):
        rid = self.store_raw()
        self.assertIn(M, json.dumps(self.stored(rid)), 'the control: the stored record is raw')
        status, body = self.request(f'/api/iac/payload/{rid}')
        self.assertEqual(status, 200)
        text = json.dumps(body)
        self.assertNotIn(M, text)
        self.assertIn(MASK, text)
        self.assertEqual(body['data']['packages'], self.RAW['packages'])
        self.assertIn(f'ssh-ed25519 {MASK} root@h', text)

    def test_the_request_for_the_ai_provider_holds_no_marker(self):
        rid = self.store_raw()
        seen = {}

        def chat(cfg, messages=None, **kw):
            seen['prompt'] = messages[0]['content']
            seen['kw'] = kw
            return {'ok': True, 'text': '<<<BEGIN_IAC>>>\nresource "x" "y" {}\n<<<END_IAC>>>', 'tokens_in': 1, 'tokens_out': 1, 'model': 'm'}

        with mock.patch.object(self.api.ai_provider, 'chat', chat):
            status, body = self.request('/api/iac/generate', 'POST', body={'request_id': rid, 'output_format': 'terraform'})
        self.assertEqual(status, 200, body)
        self.assertIn('INPUT HOST STATE', seen['prompt'], 'the control: the provider was called with the host state')
        self.assertNotIn(M, seen['prompt'])
        self.assertNotIn(M, json.dumps(body))
        self.assertIn(MASK, seen['prompt'])

    def test_the_remotepower_category_is_masked_too(self):
        # a saved script's first 500 characters and the desired host configuration are read from the server's own stores
        status, made = self.request('/api/custom-scripts', 'POST', body={
            'name': 'backup', 'body': f'#!/bin/sh\nexport DB_PASSWORD={M}-script\nrun_backup\n', 'assigned_devices': ['h1']})
        self.assertEqual(status, 201, made)
        with self.api._LockedUpdate(self.api.DEVICES_FILE) as devices:
            devices['h1']['host_config'] = {'desired': {'cron': f'0 1 * * * root x --token {M}-desired\n'}}
        self.api._LOAD_CACHE.clear()
        rid = 'srv-1'
        self.api.IAC_COLLECTION_DIR.mkdir(parents=True, exist_ok=True)
        self.api.save(self.api.IAC_COLLECTION_DIR / f'{rid}.json', {'request_id': rid, 'device_id': 'h1', 'collected_at': 1, 'categories': ['remotepower'],
                                                                    'data': {}, 'error': None})
        self.api._LOAD_CACHE.clear()
        status, body = self.request(f'/api/iac/payload/{rid}')
        self.assertEqual(status, 200)
        text = json.dumps(body)
        scripts = body['data']['remotepower']['custom_scripts']
        self.assertEqual([x['name'] for x in scripts], ['backup'], 'the control: the script assigned to the host is in the payload (the list was always empty)')
        self.assertIn('run_backup', text)
        desired = body['data']['remotepower']['host_config_desired']
        self.assertEqual(sorted(desired), ['cron'], 'the control: the desired host configuration is in the payload (it was always empty)')
        self.assertIn('0 1 * * * root x --token', desired['cron'])
        self.assertNotIn(M, text)

    def export(self):
        """GET /api/host-config/export: the handler prints the file and exits, so read what it printed."""
        out = io.StringIO()
        # the request context is what api._env() reads first, so a context that an earlier module left would win over os.environ and the header would not arrive
        self.api._RCTX.environ = dict(REQUEST_METHOD='GET', PATH_INFO='/api/host-config/export', HTTP_AUTHORIZATION='Bearer k', REMOTE_ADDR='203.0.113.50')
        self.addCleanup(setattr, self.api._RCTX, 'environ', None)
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            self.api.handle_host_config_export()
        head, _, text = out.getvalue().partition('\n\n')
        self.assertIn('200', head)
        return json.loads(text)

    def put_host_config(self):
        with self.api._LockedUpdate(self.api.DEVICES_FILE) as devices:
            devices['h1']['host_config'] = {
                'desired': {'repos': f'deb https://deploy:{M}-d@repo.example.com/ stable main\n', 'cron': f'MAILTO=root\n0 1 * * * root x --token={M}-dc\n',
                            'users': [{'name': 'alice', 'authorized_keys': [f'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{M}xxxxxxxxxxxxxxxxxxxxxxxx alice@h']}]},
                'current_collected_at': 1}
        self.api.HOST_CONFIG_CURRENT_DIR.mkdir(exist_ok=True)
        self.api.save(self.api.HOST_CONFIG_CURRENT_DIR / 'h1.json', {'collected_at': 2, 'current': {
            'netplan': f'network:\n  wifis:\n    w:\n      password: "{M}-np"\n', 'repos': f'deb https://deploy:{M}-c@repo.example.com/ stable main\n',
            'hosts': '127.0.0.1 localhost\n', 'services': ['ssh.service']}})
        self.api._LOAD_CACHE.clear()

    def test_the_host_configuration_export_holds_no_marker_and_keeps_the_public_keys(self):
        self.put_host_config()
        doc = self.export()
        text = json.dumps(doc)
        self.assertEqual(len(doc['devices']), 1, 'the control: the host is in the export')
        host = doc['devices'][0]
        self.assertEqual(host['current']['hosts'], '127.0.0.1 localhost\n')
        self.assertEqual(host['current']['services'], ['ssh.service'])
        self.assertIn('repo.example.com/ stable main', host['current']['repos'])
        # the secrets go, and so does the part of the key that is not public: the key itself stays so a changed key shows in a diff
        self.assertEqual(text.count(M), 1, text)
        self.assertIn(f'AAAAC3NzaC1lZDI1NTE5AAAAI{M}', text)
        self.assertEqual(host['desired']['users'][0]['name'], 'alice')

    def test_the_stored_host_configuration_is_not_changed_by_the_export(self):
        self.put_host_config()
        self.export()
        self.api._LOAD_CACHE.clear()
        stored = self.api.load(self.api.HOST_CONFIG_CURRENT_DIR / 'h1.json')
        self.assertIn(M, json.dumps(stored), 'the drift check reads the real text')

    def test_the_support_bundle_does_not_carry_the_hosts_files(self):
        self.store_raw()
        self.put_host_config()
        out = io.StringIO()
        # the request context is what api._env() reads first, so a context that an earlier module left would win over os.environ and the header would not arrive
        self.api._RCTX.environ = dict(REQUEST_METHOD='GET', PATH_INFO='/api/diagnostics', HTTP_AUTHORIZATION='Bearer k', REMOTE_ADDR='203.0.113.50')
        self.addCleanup(setattr, self.api._RCTX, 'environ', None)
        with contextlib.redirect_stdout(out):
            with contextlib.suppress(SystemExit):
                self.api.handle_diagnostics_bundle()
        self.assertIn('config_scrubbed', out.getvalue(), 'the control: the bundle was written')
        self.assertNotIn(M, out.getvalue())

    def test_the_shareable_export_does_not_carry_the_hosts_files(self):
        self.store_raw()
        self.put_host_config()
        buf = io.BytesIO()
        # the request context is what api._env() reads first, so a context that an earlier module left would win over os.environ and the header would not arrive
        self.api._RCTX.environ = dict(REQUEST_METHOD='GET', PATH_INFO='/api/export', HTTP_AUTHORIZATION='Bearer k', REMOTE_ADDR='203.0.113.50')
        self.addCleanup(setattr, self.api._RCTX, 'environ', None)
        real_stdout = sys.stdout

        class _Out:
            buffer = buf

            def write(self, s):
                return len(s)

            def flush(self):
                pass

        sys.stdout = _Out()
        try:
            with mock.patch.object(self.api, '_run_data_backup', lambda **k: None):
                with contextlib.suppress(SystemExit):
                    self.api.handle_export()
        finally:
            sys.stdout = real_stdout
        zf = zipfile.ZipFile(io.BytesIO(buf.getvalue()))
        self.assertIn('config.json', zf.namelist(), 'the control: the archive was written')
        leaked = [n for n in zf.namelist() if M.encode() in zf.read(n) and n != 'devices.json']
        self.assertEqual(leaked, [], 'no store that holds what a host sent leaves in the shareable export')

    def test_the_server_masks_with_the_one_helper(self):
        src = (ROOT / 'server' / 'cgi-bin' / 'api.py').read_text()
        body = src[src.index('def _iac_mask_secrets'):]
        body = body[:body.index('\ndef ', 10)]
        self.assertIn('secret_mask_mod.mask_secrets_in_tree', body)
        self.assertNotIn('_IAC_SECRET_PATTERN', src)

    def test_the_page_says_what_the_code_does(self):
        html = (ROOT / 'server' / 'html' / 'index.html').read_text()
        sub = html[html.index('id="page-iac"'):]
        sub = re.sub(r'\s+', ' ', sub[:sub.index('</div>', sub.index('page-subtitle'))])
        self.assertNotIn('Sensitive env vars and SSH keys are masked before leaving the host', sub)
        self.assertRegex(sub, r'masks? .*password')
        self.assertRegex(sub, r'(?i)private key')
        self.assertRegex(sub, r'(?i)on the host')
        self.assertRegex(sub, r'(?i)again|server masks')


if __name__ == '__main__':
    unittest.main()
