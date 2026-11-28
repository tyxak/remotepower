#!/usr/bin/env python3
"""8.0.2: the host owner's switch of the SSH gateway closes a tunnel that is open, and taking it away brings the tunnel back.

The agent refuses the gateway whatever the server says when `/etc/remotepower/sshgw-disabled` exists (the host owner's kill switch), when audit (read-only) mode is on, and in a container. It looked
at that only before it opened a tunnel. So creating the file did not close a tunnel that was already open (every account the gateway admits kept its path to the host's sshd), and once the
agent had found the file its tunnel thread ended for good: the heartbeat starts the thread once, so taking the file away did not bring the tunnel back until the agent was restarted.

Now `_sshgw_serve` is given the check (`blocked=`) and closes the WebSocket as soon as it answers a reason, and the thread waits five seconds and looks again instead of returning.

Driven here with the real `_sshgw_tunnel_thread` of the Linux agent, a fake WebSocket and a file in a scratch folder (the sleeps of the agent are shortened so that the test takes seconds). The Windows and
macOS agents carry no tunnel, which is checked, so the fix has one place.
"""
import asyncio
import importlib.machinery
import importlib.util
import pathlib
import tempfile
import threading
import time
import unittest
from unittest import mock

_ROOT = pathlib.Path(__file__).resolve().parent.parent
_REAL_SLEEP = asyncio.sleep


def _load_agent():
    loader = importlib.machinery.SourceFileLoader('rp_agent_killswitch', str(_ROOT / 'client' / 'remotepower-agent'))
    spec = importlib.util.spec_from_loader('rp_agent_killswitch', loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


async def _quick_sleep(seconds, *a, **k):
    """A second of the agent's is a few hundredths here."""
    return await _REAL_SLEEP(min(seconds, 1) / 25.0, *a, **k)


class _FakeWS:
    def __init__(self):
        self.q = asyncio.Queue()
        self.closed = False

    async def send(self, data):
        return None

    async def close(self):
        self.closed = True
        await self.q.put(None)

    def __aiter__(self):
        return self

    async def __anext__(self):
        item = await self.q.get()
        if item is None:
            raise StopAsyncIteration
        return item


def _wait(cond, secs=10.0):
    end = time.time() + secs
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


class TestTheKillSwitchOfTheHostOwner(unittest.TestCase):
    def setUp(self):
        self.agent = _load_agent()
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix='rp-killswitch-'))
        self.addCleanup(lambda: [p.unlink() for p in self.tmp.glob('*')] and None)
        self.flag = self.tmp / 'sshgw-disabled'
        self.agent.SSHGW_DISABLED_FILE = self.flag
        self.agent._PUSH_AVAILABLE = True
        self.agent._SSL_CTX = None
        self.agent._WS_HEADER_KW = 'additional_headers'
        self.agent._audit_mode = lambda: False
        self.agent.IN_CONTAINER = False
        self.state = {'connects': 0, 'ws': None, 'loop': None}
        state = self.state

        class Conn:
            async def __aenter__(self_inner):
                state['connects'] += 1
                state['loop'] = asyncio.get_running_loop()
                state['ws'] = _FakeWS()
                return state['ws']

            async def __aexit__(self_inner, *a):
                return False

        self.agent._WS_CONNECT = lambda url, **kw: Conn()
        patcher = mock.patch('asyncio.sleep', _quick_sleep)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.agent._sshgw_tunnel_thread, args=('https://rp.example', 'dev1', 'tok', self.stop), daemon=True)
        self.addCleanup(lambda: self.thread.is_alive() and self.thread.join(5))      # a test that never started it has nothing to wait for
        self.addCleanup(self.stop.set)

    def start(self):
        self.thread.start()

    def drop_connection(self):
        self.state['loop'].call_soon_threadsafe(self.state['ws'].q.put_nowait, None)

    def test_without_the_file_the_tunnel_connects(self):
        """Control: the instrument sees a tunnel come up, so what follows is not a thread that never started."""
        self.start()
        self.assertTrue(_wait(lambda: self.state['connects'] == 1), self.state)

    def test_creating_the_file_closes_a_tunnel_that_is_open(self):
        self.start()
        self.assertTrue(_wait(lambda: self.state['connects'] == 1))
        ws = self.state['ws']
        self.assertFalse(ws.closed)
        self.flag.write_text('')
        self.assertTrue(_wait(lambda: ws.closed), 'the open tunnel is still open with the switch on')
        self.assertTrue(self.thread.is_alive(), 'the thread waits, it does not leave')
        time.sleep(0.5)
        self.assertEqual(self.state['connects'], 1, 'and it does not connect again while the file is there')

    def test_a_dropped_connection_with_the_file_there_does_not_end_the_thread_and_taking_the_file_away_brings_the_tunnel_back(self):
        self.flag.write_text('')
        self.start()
        time.sleep(0.6)
        self.assertEqual(self.state['connects'], 0, 'with the file there, no tunnel is opened')
        self.assertTrue(self.thread.is_alive())
        self.flag.unlink()
        self.assertTrue(_wait(lambda: self.state['connects'] == 1), 'taking the file away brings the tunnel back without a restart of the agent')
        self.assertTrue(self.thread.is_alive())

    def test_the_tunnel_that_was_closed_comes_back_when_the_file_goes(self):
        self.start()
        self.assertTrue(_wait(lambda: self.state['connects'] == 1))
        self.flag.write_text('')
        self.assertTrue(_wait(lambda: self.state['ws'].closed))
        time.sleep(0.4)
        self.flag.unlink()
        self.assertTrue(_wait(lambda: self.state['connects'] == 2), 'closed by the switch, back after it: %r' % self.state)

    def test_audit_mode_closes_an_open_tunnel_too(self):
        flags = {'audit': False}
        self.agent._audit_mode = lambda: flags['audit']
        self.start()
        self.assertTrue(_wait(lambda: self.state['connects'] == 1))
        ws = self.state['ws']
        flags['audit'] = True
        self.assertTrue(_wait(lambda: ws.closed), 'audit mode refuses the gateway: an open tunnel is closed')
        flags['audit'] = False
        self.assertTrue(_wait(lambda: self.state['connects'] == 2), 'and it returns when the mode is off')

    def test_the_relay_is_not_closed_by_a_caller_that_gives_no_check(self):
        """The relay still serves a caller that passes no `blocked` function (the tests of the framing do), so the default is the old behaviour."""
        async def go():
            ws = _FakeWS()
            task = asyncio.ensure_future(self.agent._sshgw_serve(ws, threading.Event(), 22))
            await _REAL_SLEEP(0.2)
            closed = ws.closed
            await ws.q.put(None)
            await task
            return closed
        self.assertFalse(asyncio.run(go()))

    def test_only_the_linux_agent_carries_a_tunnel(self):
        for name in ('remotepower-agent-win.py', 'remotepower-agent-mac.py'):
            text = (_ROOT / 'client' / name).read_text(encoding='utf-8')
            self.assertNotIn('def _sshgw_tunnel_thread', text, name)
            self.assertNotIn('def _sshgw_serve', text, name)
        a = (_ROOT / 'client' / 'remotepower-agent').read_bytes()
        b = (_ROOT / 'client' / 'remotepower-agent.py').read_bytes()
        self.assertEqual(a, b, 'the two copies of the Linux agent are the same file')


if __name__ == '__main__':
    unittest.main()
