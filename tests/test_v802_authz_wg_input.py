#!/usr/bin/env python3
"""8.0.2: a WG Access tunnel's clients reach only the dashboard, ping and (when the tunnel hands out the hub as its resolver) DNS on the hub host itself, whatever the tunnel's Reach.

`packaging/remotepower-wg-apply` built a forward chain and a masquerade chain per tunnel. A packet that is addressed to the hub host itself never takes the forward path, so the Reach of a tunnel
(dashboard only, a group, a tag, the whole fleet) limited what a client reached THROUGH the hub and nothing of what it reached ON the hub: a client of a "dashboard only" tunnel connected to SSH and to a
database bound to all addresses. The guide said so ("it does not limit the hub itself"). Each tunnel has an input chain now: for what arrives on the tunnel interface it accepts the return traffic of an
allowed connection, ping, the dashboard's TCP ports (80 and 443, or `RP_WG_DASHBOARD_PORTS`), DNS for the resolver the tunnel hands out, and everything addressed to a host that the Reach names (the hub
is a fleet host too), and drops the rest. It only removes access: traffic that does not arrive on the tunnel interface, the WireGuard handshake from the internet among it, is not looked at.

What this holds:

* always (no root, no nft): the helper's own list of commands for each Reach is read by a small evaluator that answers accept or drop for sample packets: SSH and a database are dropped for every
  Reach, the dashboard and ping are accepted, DNS only for the resolver the tunnel names, a port list from the spec replaces the default, a Reach that names the hub opens the hub whole, and a narrower
  second sync leaves no accept behind;
* the server's spec carries the ports and the resolver, the helper validates both and refuses a bad one, and removing a tunnel removes the input chain with the others;
* when this machine allows it (unprivileged user and network namespaces, `nft`, `ip`, `nsenter`): the same rules are loaded into real nftables and a client in a namespace of its own sends real packets to
  listeners on 22, 443, 5432 and 8443 and a DNS query (before the rules every one of them is answered, which is the finding).
"""
import contextlib
import importlib.machinery
import importlib.util
import io
import ipaddress
import json
import os
import pathlib
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

_ROOT = pathlib.Path(__file__).resolve().parent.parent
_HELPER = _ROOT / 'packaging' / 'remotepower-wg-apply'
_CGI = _ROOT / 'server' / 'cgi-bin'


def _load_helper():
    loader = importlib.machinery.SourceFileLoader('wg_apply_input_test', str(_HELPER))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader('wg_apply_input_test', loader))
    loader.exec_module(mod)
    return mod


H = _load_helper()
sys.path.insert(0, str(_CGI))
spec_ = importlib.util.spec_from_file_location('wg_access_input_test', _CGI / 'wg_access.py')
W = importlib.util.module_from_spec(spec_)
spec_.loader.exec_module(W)

HUB = '10.97.3.1'
IFACE = 'rp-wg0'


def spec(forward, full, reach, **extra):
    s = {'iface': IFACE, 'listen_port': 51820, 'address': HUB + '/24', 'forward': forward, 'masquerade': bool(forward or full), 'reach_cidrs': reach, 'full_tunnel': full, 'peers': []}
    s.update(extra)
    return H._validate_spec(IFACE, s)


# a tunnel for each Reach the guide names: dashboard only, a group or a tag (two fleet hosts), the whole fleet, the internet
SCENARIOS = {
    'dashboard only': spec(False, False, []),
    'a group': spec(True, False, ['192.0.2.10/32', '192.0.2.11/32']),
    'a tag': spec(True, False, ['192.0.2.20/32']),
    'the whole fleet': spec(True, False, ['192.0.2.0/24']),
    'the internet': spec(True, True, ['192.0.2.10/32']),
}


# ── a small reader of the generated rules ────────────────────────────────────────────────────────────────────────────────────────────

def _rules(commands):
    """The rule commands of the input chain, as the token lists after `iifname <iface>` (the chain command itself is checked on its own)."""
    out = []
    for argv in commands:
        if argv[:2] == ['add', 'rule']:
            assert argv[5:7] == ['iifname', IFACE], argv
            out.append(argv[7:])
    return out


def _braced(tokens, i):
    """The items of `{ a , b }` starting at tokens[i] == '{', and the index after the closing brace."""
    assert tokens[i] == '{'
    j = tokens.index('}', i)
    return [t for t in tokens[i + 1:j] if t != ','], j + 1


def _matches(tokens, pkt):
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t == 'ct' and tokens[i + 1] == 'state':
            if pkt['state'] not in tokens[i + 2].split(','):
                return False
            i += 3
        elif t == 'icmp' and tokens[i + 1] == 'type':
            items, i = _braced(tokens, i + 2)
            if pkt['proto'] != 'icmp' or pkt.get('icmp_type') not in items:
                return False
        elif t in ('tcp', 'udp') and tokens[i + 1] == 'dport':
            if pkt['proto'] != t:
                return False
            if tokens[i + 2] == '{':
                items, i = _braced(tokens, i + 2)
            else:
                items, i = [tokens[i + 2]], i + 3
            if str(pkt['dport']) not in items:
                return False
        elif t == 'ip' and tokens[i + 1] == 'daddr':
            if ipaddress.ip_address(pkt['dst']) not in ipaddress.ip_network(tokens[i + 2], strict=False):
                return False
            i += 3
        else:
            raise AssertionError('a rule shape this reader does not know: %r' % (tokens,))
    return True


def verdict(commands, **pkt):
    """accept or drop for one packet that arrives on the tunnel interface, by the chain's rules in order (the chain's policy is accept)."""
    pkt = dict({'state': 'new', 'proto': 'tcp', 'dst': HUB, 'dport': 0}, **pkt)
    for tokens in _rules(commands):
        verdict_ = tokens[-1]
        if _matches(tokens[:-1], pkt):
            return verdict_
    return 'accept'


def tcp(commands, port, dst=HUB):
    return verdict(commands, proto='tcp', dport=port, dst=dst)


class TestEveryReachProtectsTheHubHost(unittest.TestCase):
    def test_ssh_and_a_database_are_dropped_for_every_reach(self):
        for name, sp in SCENARIOS.items():
            cmds = H.input_commands(IFACE, sp)
            for port in (22, 3306, 5432, 6379, 8080):
                self.assertEqual(tcp(cmds, port), 'drop', (name, port, 'a client reaches a service of the hub host that its Reach does not name'))

    def test_the_dashboard_and_ping_are_accepted_for_every_reach(self):
        for name, sp in SCENARIOS.items():
            cmds = H.input_commands(IFACE, sp)
            for port in (80, 443):
                self.assertEqual(tcp(cmds, port), 'accept', (name, port))
            self.assertEqual(verdict(cmds, proto='icmp', icmp_type='echo-request'), 'accept', name)
            self.assertEqual(verdict(cmds, proto='icmp', icmp_type='redirect'), 'drop', name)

    def test_the_return_traffic_of_an_allowed_connection_is_accepted(self):
        cmds = H.input_commands(IFACE, SCENARIOS['dashboard only'])
        self.assertEqual(verdict(cmds, state='established', proto='tcp', dport=22), 'accept')
        self.assertEqual(verdict(cmds, state='new', proto='tcp', dport=22), 'drop')

    def test_dns_is_accepted_for_the_resolver_the_tunnel_names_and_for_no_other(self):
        cmds = H.input_commands(IFACE, spec(False, False, [], dns=HUB))
        for proto in ('udp', 'tcp'):
            self.assertEqual(verdict(cmds, proto=proto, dport=53, dst=HUB), 'accept', proto)
        self.assertEqual(verdict(cmds, proto='udp', dport=53, dst='10.97.3.9'), 'drop')
        none = H.input_commands(IFACE, SCENARIOS['dashboard only'])
        self.assertEqual(verdict(none, proto='udp', dport=53), 'drop', 'a tunnel that hands out no resolver answers no DNS')

    def test_a_port_list_in_the_spec_replaces_the_default(self):
        cmds = H.input_commands(IFACE, spec(False, False, [], dashboard_ports=[8443]))
        self.assertEqual((tcp(cmds, 8443), tcp(cmds, 443), tcp(cmds, 80)), ('accept', 'drop', 'drop'))

    def test_a_reach_that_names_the_hub_opens_the_hub_whole_and_no_other_address(self):
        cmds = H.input_commands(IFACE, spec(True, False, [HUB + '/32']))
        self.assertEqual(tcp(cmds, 22), 'accept')
        cmds = H.input_commands(IFACE, spec(True, False, ['192.0.2.10/32']))
        self.assertEqual(tcp(cmds, 22), 'drop')
        self.assertEqual(tcp(cmds, 22, dst='192.0.2.10'), 'accept', 'the reach names that address, so a service of the hub that holds it is open')

    def test_the_chain_is_an_input_hook_chain_with_the_rules_in_the_order_that_matter(self):
        cmds = H.input_commands(IFACE, SCENARIOS['a group'])
        self.assertEqual(cmds[0][:5], ['add', 'chain', 'inet', H.NFT_TABLE, H.in_chain(IFACE)])
        self.assertIn('input', cmds[0])
        self.assertEqual(_rules(cmds)[-1], ['drop'], 'the last rule drops the rest')
        self.assertEqual(_rules(cmds)[0][:3], ['ct', 'state', 'established,related'])


class TestTheHelperBuildsAndRemovesTheChain(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self._saved = (H.nft, H.nft_ensure_table)
        H.nft = lambda args: (self.calls.append(list(args)) or (0, '', ''))
        H.nft_ensure_table = lambda: None

    def tearDown(self):
        H.nft, H.nft_ensure_table = self._saved

    def test_a_rebuild_makes_the_input_chain_before_the_forward_chain(self):
        for name, sp in SCENARIOS.items():
            self.calls.clear()
            H.nft_rebuild_iface(IFACE, sp, 'eth0')
            chains = [c for c in self.calls if c[:2] == ['add', 'chain']]
            hooks = [c[c.index('hook') + 1] for c in chains if 'hook' in c]
            self.assertEqual(hooks[0], 'input', (name, hooks))
            self.assertIn('input', hooks, name)

    def test_removing_a_tunnel_removes_all_of_its_chains(self):
        H.nft_delete_iface_chains(IFACE)
        gone = {c[-1] for c in self.calls if c[:2] == ['delete', 'chain']}
        self.assertEqual(gone, {H.fwd_chain(IFACE), H.post_chain(IFACE), H.in_chain(IFACE)})

    def test_a_second_sync_starts_by_deleting_what_the_first_made(self):
        H.nft_rebuild_iface(IFACE, SCENARIOS['the whole fleet'], 'eth0')
        first = list(self.calls)
        self.calls.clear()
        H.nft_rebuild_iface(IFACE, SCENARIOS['a tag'], 'eth0')
        deletes = [c for c in self.calls if c[:2] == ['delete', 'chain']]
        self.assertEqual({c[-1] for c in deletes}, {H.fwd_chain(IFACE), H.post_chain(IFACE), H.in_chain(IFACE)})
        # the old accept for the whole /24 does not come back
        self.assertNotIn('192.0.2.0/24', [t for c in self.calls for t in c])
        self.assertIn('192.0.2.0/24', [t for c in first for t in c])


class TestTheSpecCarriesAndTheHelperChecksThePortsAndTheResolver(unittest.TestCase):
    def setUp(self):
        self._env = os.environ.pop('RP_WG_DASHBOARD_PORTS', None)

    def tearDown(self):
        os.environ.pop('RP_WG_DASHBOARD_PORTS', None)
        if self._env is not None:
            os.environ['RP_WG_DASHBOARD_PORTS'] = self._env

    def _spec(self, **tunnel):
        t = {'iface': IFACE, 'pool': '10.97.3.0/24', 'listen_port': 51820, 'allow_internet': False}
        t.update(tunnel)
        return W.build_sync_spec(t, [], [])

    def test_the_default_ports_are_the_shipped_nginx_ports(self):
        self.assertEqual(self._spec()['dashboard_ports'], [80, 443])

    def test_the_environment_names_other_ports_and_a_mistake_cannot_lock_the_clients_out(self):
        os.environ['RP_WG_DASHBOARD_PORTS'] = '8443, 8080,8443'
        self.assertEqual(self._spec()['dashboard_ports'], [8443, 8080])
        for junk in ('', 'abc', '0', '70000', '²', '-1'):
            os.environ['RP_WG_DASHBOARD_PORTS'] = junk
            self.assertEqual(self._spec()['dashboard_ports'], [80, 443], junk)
        os.environ['RP_WG_DASHBOARD_PORTS'] = ','.join(str(7000 + i) for i in range(12))
        self.assertEqual(len(self._spec()['dashboard_ports']), 8)

    def test_the_resolver_is_carried_when_it_is_an_address(self):
        self.assertEqual(self._spec(dns=HUB)['dns'], HUB)
        self.assertEqual(self._spec(dns='not an address')['dns'], '')
        self.assertEqual(self._spec()['dns'], '')

    def test_the_helper_refuses_a_bad_port_list_or_resolver(self):
        base = {'iface': IFACE, 'listen_port': 51820, 'address': HUB + '/24', 'peers': []}
        for bad in ({'dashboard_ports': 'x'}, {'dashboard_ports': [0]}, {'dashboard_ports': [70000]}, {'dashboard_ports': [True]}, {'dashboard_ports': list(range(1, 12))},
                    {'dashboard_ports': ['443']}, {'dns': 'a b'}, {'dns': 5}):
            with self.assertRaises(SystemExit, msg=bad), contextlib.redirect_stdout(io.StringIO()):      # the helper answers with a JSON error on stdout
                H._validate_spec(IFACE, dict(base, **bad))
        ok = H._validate_spec(IFACE, dict(base, dashboard_ports=[443, 443, 8443], dns='192.0.2.53'))
        self.assertEqual((ok['dashboard_ports'], ok['dns']), ([443, 8443], '192.0.2.53'))


# ── real nftables and real packets, when this machine allows it ──────────────────────────────────────────────────────────────────────

_LIVE = r'''
import importlib.machinery, importlib.util, json, socket, subprocess, sys, threading, time
H = importlib.util.module_from_spec(importlib.util.spec_from_loader('h', importlib.machinery.SourceFileLoader('h', sys.argv[1])))
importlib.machinery.SourceFileLoader('h', sys.argv[1]).exec_module(H)
def sh(*a, check=True): return subprocess.run(a, capture_output=True, text=True, check=check)
child = subprocess.Popen(['unshare', '-n', 'sleep', '120']); time.sleep(0.5); pid = child.pid
sh('ip', 'link', 'set', 'lo', 'up'); sh('ip', 'link', 'add', 'rp-wg0', 'type', 'veth', 'peer', 'name', 'client0'); sh('ip', 'link', 'set', 'client0', 'netns', str(pid))
sh('ip', 'addr', 'add', '10.97.3.1/24', 'dev', 'rp-wg0'); sh('ip', 'link', 'set', 'rp-wg0', 'up')
sh('nsenter', '-t', str(pid), '-n', 'ip', 'link', 'set', 'lo', 'up'); sh('nsenter', '-t', str(pid), '-n', 'ip', 'addr', 'add', '10.97.3.2/24', 'dev', 'client0'); sh('nsenter', '-t', str(pid), '-n', 'ip', 'link', 'set', 'client0', 'up')
stop = threading.Event()
keep = []
for port in (22, 443, 5432, 8443):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('0.0.0.0', port)); s.listen(16); keep.append(s)
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(('0.0.0.0', 53)); u.settimeout(0.3)
def serve():
    while not stop.is_set():
        try:
            d, a = u.recvfrom(512); u.sendto(b'pong', a)
        except socket.timeout: continue
        except OSError: return
threading.Thread(target=serve, daemon=True).start()
CLIENT = """
import json, socket, subprocess
res = {}
for port in (22, 443, 5432, 8443):
    s = socket.socket(); s.settimeout(1.0)
    try: s.connect(('10.97.3.1', port)); res['tcp%d' % port] = 'open'
    except socket.timeout: res['tcp%d' % port] = 'dropped'
    except ConnectionRefusedError: res['tcp%d' % port] = 'refused'
    finally: s.close()
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(1.0)
try: u.sendto(b'ping', ('10.97.3.1', 53)); u.recvfrom(16); res['udp53'] = 'answered'
except socket.timeout: res['udp53'] = 'dropped'
r = subprocess.run(['ping', '-c', '1', '-W', '1', '10.97.3.1'], capture_output=True, text=True)
res['ping'] = 'answered' if r.returncode == 0 else 'dropped'
print(json.dumps(res))
"""
def probe():
    r = subprocess.run(['nsenter', '-t', str(pid), '-n', sys.executable, '-c', CLIENT], capture_output=True, text=True)
    return json.loads(r.stdout.strip().splitlines()[-1])
def spec(forward, full, reach, **extra):
    s = {'iface': 'rp-wg0', 'listen_port': 51820, 'address': '10.97.3.1/24', 'forward': forward, 'masquerade': bool(forward or full), 'reach_cidrs': reach, 'full_tunnel': full, 'peers': []}
    s.update(extra); return H._validate_spec('rp-wg0', s)
out = {'no rule': probe()}
for name, sp in (('dashboard only', spec(False, False, [])), ('a group', spec(True, False, ['192.0.2.10/32'])), ('the internet', spec(True, True, ['192.0.2.10/32'])),
                 ('resolver is the hub', spec(False, False, [], dns='10.97.3.1')), ('reach names the hub', spec(True, False, ['10.97.3.1/32'])),
                 ('port 8443', spec(False, False, [], dashboard_ports=[8443]))):
    H.nft_rebuild_iface('rp-wg0', sp, 'eth0'); out[name] = probe()
H.nft_rebuild_iface('rp-wg0', spec(True, False, ['10.97.3.1/32']), 'eth0'); H.nft_rebuild_iface('rp-wg0', spec(True, False, ['192.0.2.10/32']), 'eth0'); out['narrowed'] = probe()
H.nft_delete_iface_chains('rp-wg0'); out['chains deleted'] = probe()
stop.set(); child.kill(); print(json.dumps(out))
'''


def _live_possible():
    if not all(shutil.which(t) for t in ('unshare', 'nft', 'ip', 'nsenter', 'ping')):
        return False
    try:
        r = subprocess.run(['unshare', '-Urn', 'sh', '-c', 'nft add table inet rp_probe && ip link set lo up'], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0


@unittest.skipUnless(_live_possible(), 'needs unprivileged user and network namespaces, nft, ip, nsenter and ping')
class TestRealNftablesAndRealPackets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        r = subprocess.run(['unshare', '-Urn', sys.executable, '-c', _LIVE, str(_HELPER)], capture_output=True, text=True, timeout=240)
        if r.returncode != 0 or not r.stdout.strip():
            raise AssertionError('the namespace run failed:\n' + r.stderr[-2000:])
        cls.out = json.loads(r.stdout.strip().splitlines()[-1])

    def test_before_the_rules_a_client_reaches_every_service_of_the_hub(self):
        """Control: the finding, and proof that a dropped port below is the rule and not the harness."""
        self.assertEqual([self.out['no rule'][k] for k in ('tcp22', 'tcp443', 'tcp5432', 'udp53', 'ping')], ['open', 'open', 'open', 'answered', 'answered'])

    def test_ssh_and_a_database_are_dropped_and_the_dashboard_and_ping_answered_for_every_reach(self):
        for name in ('dashboard only', 'a group', 'the internet'):
            r = self.out[name]
            self.assertEqual((r['tcp22'], r['tcp5432'], r['tcp8443'], r['udp53']), ('dropped',) * 4, name)
            self.assertEqual((r['tcp443'], r['ping']), ('open', 'answered'), name)

    def test_dns_is_answered_when_the_hub_is_the_resolver(self):
        self.assertEqual(self.out['resolver is the hub']['udp53'], 'answered')

    def test_a_reach_that_names_the_hub_opens_it_and_a_narrower_sync_closes_it_again(self):
        self.assertEqual(self.out['reach names the hub']['tcp22'], 'open')
        self.assertEqual(self.out['narrowed']['tcp22'], 'dropped')

    def test_the_port_list_decides_which_ports_are_the_dashboard(self):
        r = self.out['port 8443']
        self.assertEqual((r['tcp8443'], r['tcp443']), ('open', 'dropped'))

    def test_when_the_chains_are_deleted_the_hosts_own_firewall_decides_again(self):
        self.assertEqual(self.out['chains deleted']['tcp22'], 'open')


if __name__ == '__main__':
    unittest.main()
