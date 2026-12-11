"""8.0.4: require-pq-signatures closes every channel require-signed-commands closes.

The flag file said "refuse anything without a valid ML-DSA-87 signature", and the command channel did. Custom scripts, host
config, quarantine, guard restore/delete, host probes and a compose deploy without a payload hash asked only for
require-signed-commands, so a host with the post-quantum flag alone still ran unsigned scripts from the server as root.
All of them ask one function per agent, so that function is what is held here, with real flag files.

RP_V804_AGENT_DIR points the loader at another copy of the agents (used to show the test failing on the old code).
"""
import importlib.machinery
import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
AGENT_DIR = Path(os.environ.get('RP_V804_AGENT_DIR') or ROOT / 'client')
AGENTS = {'': 'remotepower-agent.py', '_win': 'remotepower-agent-win.py', '_mac': 'remotepower-agent-mac.py'}


def _load(sfx):
    loader = importlib.machinery.SourceFileLoader(f'agent_v804_pq{sfx or "_linux"}', str(AGENT_DIR / AGENTS[sfx]))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestPqFlagClosesTheOtherChannels(unittest.TestCase):
    def _flags(self, sfx, mod, d, cmds, pq):
        cmd_file, pq_file = d / 'require-signed-commands', d / 'require-pq-signatures'
        for p, on in ((cmd_file, cmds), (pq_file, pq)):
            if on:
                p.write_text('')
        if sfx == '':
            return [mock.patch.object(mod, 'REQUIRE_SIGNED_CMDS_FILE', cmd_file),
                    mock.patch.object(mod, 'REQUIRE_PQ_FILE', pq_file),
                    mock.patch.object(mod, 'RELEASE_MLDSA_PUBKEY_FILE', d / 'release-mldsa.pub')]
        if sfx == '_win':
            return [mock.patch.object(mod, '_data_dir', lambda: str(d))]
        return [mock.patch.object(mod, '_REQUIRE_SIGNED_CMDS_MAC', str(cmd_file)),
                mock.patch.object(mod, '_REQUIRE_PQ_MAC', str(pq_file))]

    def test_the_gate_and_the_reported_names(self):
        for sfx in AGENTS:
            mod = _load(sfx)
            for cmds, pq in ((False, False), (True, False), (False, True), (True, True)):
                with self.subTest(agent=sfx or 'linux', cmds=cmds, pq=pq), tempfile.TemporaryDirectory() as t:
                    patches = self._flags(sfx, mod, Path(t), cmds, pq)
                    for p in patches:
                        p.start()
                    try:
                        gate = getattr(mod, '_require_signed_commands' + sfx)()
                        names = getattr(mod, '_release_pins' + sfx)().split(',')
                    finally:
                        for p in reversed(patches):
                            p.stop()
                    self.assertEqual(gate, cmds or pq)
                    self.assertEqual('require-signed-commands' in names, cmds, names)
                    self.assertEqual('require-pq' in names, pq, names)

    def test_linux_compose_deploy_without_a_hash_is_refused(self):
        mod = _load('')
        with tempfile.TemporaryDirectory() as t:
            patches = self._flags('', mod, Path(t), False, True)
            for p in patches:
                p.start()
            try:
                out = mod._run_compose_deploy('compose_deploy:up:abc123')
            finally:
                for p in reversed(patches):
                    p.stop()
        self.assertIn('no payload hash', out['output'])


if __name__ == '__main__':
    unittest.main()
