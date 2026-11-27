#!/usr/bin/env python3
"""8.0.2: one flow datagram cannot end the NetFlow / IPFIX / sFlow receiver.

The receiver listens on a UDP port and accepts a datagram when its source address is the address of an enrolled exporter. A UDP
source address can be forged by anyone who can reach the port, so the content of such a datagram is not trusted.

Two things were wrong with a field of a data record. The parser read a counter byte by byte whatever its length, so a field of
32,000 bytes took 0.06 s (the time grows with the square of the length; a datagram of 64 KB with two of them took 0.12 s). And
a field of 1,900 bytes made an integer of more than 4,300 digits, which json.dumps refuses with a ValueError. That error came
out of _post, outside its try, up through the receive loop and main(), which logged "fatal" and returned: one datagram of 1,960
bytes ended the process, and systemd started it again with the templates and the unsent flows gone.

A counter, a port and a protocol are 1 to 8 bytes (RFC 7011, section 6.2), so a longer field now reads as 0. The body of a post
is built inside the try, and the loop sends through _forward, which never raises.
"""
import ast
import importlib.util
import inspect
import json
import logging
import os
import random
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_CGI = _ROOT / 'server' / 'cgi-bin'
_FLOW = _ROOT / 'server' / 'flow'
os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802flow-'))
sys.path.insert(0, str(_CGI))
sys.path.insert(0, str(_FLOW))

import flow_parse  # noqa: E402

_spec = importlib.util.spec_from_file_location('flowd_v802', _FLOW / 'remotepower-flowd.py')
flowd = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(flowd)

flowd.log.setLevel(logging.CRITICAL)      # the tests make it log the windows it drops

EXPORTER = '192.0.2.1'


def _datagram(fields, ipfix=False, records=1, filler=b'\xff'):
    """A NetFlow v9 (or IPFIX) datagram: one template of `fields` [(type, length)], then `records` data records. The source and the
    destination address are always present, and every other field is filled with `filler`."""
    tbody = struct.pack('>HH', 256, len(fields)) + b''.join(struct.pack('>HH', t, n) for t, n in fields)
    addresses = {8: b'\xc0\x00\x02\x01', 12: b'\xc0\x00\x02\x02'}
    rec = b''.join(addresses.get(t, filler * n) for t, n in fields)
    data = struct.pack('>HH', 256, 4 + len(rec) * records) + rec * records
    tmpl = struct.pack('>HH', 2 if ipfix else 0, 4 + len(tbody)) + tbody
    body = tmpl + data
    if ipfix:
        return struct.pack('>HHIII', 10, 16 + len(body), 0, 0, 1) + body
    return struct.pack('>HHIIII', 9, 2, 0, 0, 0, 1) + body


class TestALongCounterFieldIsNotACounter(unittest.TestCase):
    def test_a_field_of_1900_bytes_does_not_make_a_value_json_refuses(self):
        dg = _datagram([(8, 4), (12, 4), (1, 1900), (2, 4)])
        self.assertLess(len(dg), 2100)
        recs = flow_parse.parse(dg, EXPORTER, flow_parse.TemplateCache())
        self.assertEqual(len(recs), 1)
        agg = flowd._aggregate(recs)
        json.dumps(agg)       # raised "Exceeds the limit (4300 digits)" before
        self.assertEqual(recs[0]['bytes'], 0)

    def test_the_post_of_such_a_value_is_a_failed_post_and_not_an_exception(self):
        self.assertFalse(flowd._post('tok', {'total_bytes': 10 ** 5000}))

    def test_a_long_field_is_not_read_in_quadratic_time(self):
        dg = _datagram([(8, 4), (12, 4), (1, 32000), (2, 32000)])
        self.assertLess(len(dg), 65536)
        best = min(self._time_of(dg) for _ in range(3))
        self.assertLess(best, 0.04, 'a datagram of %d bytes took %.3f s to parse' % (len(dg), best))

    @staticmethod
    def _time_of(dg):
        t0 = time.perf_counter()
        flow_parse.parse(dg, EXPORTER, flow_parse.TemplateCache())
        return time.perf_counter() - t0

    def test_a_counter_of_one_to_eight_bytes_is_still_read(self):
        for n in (1, 2, 4, 8):
            with self.subTest(length=n):
                dg = _datagram([(8, 4), (12, 4), (1, n), (2, n)], filler=b'\x01')
                recs = flow_parse.parse(dg, EXPORTER, flow_parse.TemplateCache())
                self.assertEqual(recs[0]['bytes'], int.from_bytes(b'\x01' * n, 'big'))
        top = _datagram([(8, 4), (12, 4), (1, 8), (2, 4)], filler=b'\xff')
        self.assertEqual(flow_parse.parse(top, EXPORTER, flow_parse.TemplateCache())[0]['bytes'], 2 ** 64 - 1)

    def test_the_same_holds_for_ipfix(self):
        dg = _datagram([(8, 4), (12, 4), (1, 1900), (2, 4)], ipfix=True)
        recs = flow_parse.parse(dg, EXPORTER, flow_parse.TemplateCache())
        self.assertEqual(len(recs), 1)
        json.dumps(flowd._aggregate(recs))


class TestTheLoopCannotBeEndedByOneWindow(unittest.TestCase):
    def test_a_window_that_cannot_be_rolled_up_is_dropped(self):
        self.assertFalse(flowd._forward('tok', [{'src': '192.0.2.1', 'dst': '192.0.2.2', 'dport': 1, 'proto': 6, 'bytes': 'not a number'}]))

    def test_a_window_that_cannot_be_encoded_is_dropped(self):
        self.assertFalse(flowd._forward('tok', [{'src': '192.0.2.1', 'dst': '192.0.2.2', 'dport': 1, 'proto': 6, 'bytes': 10 ** 5000}]))

    def test_the_loop_sends_only_through_the_guard(self):
        self.assertEqual(self._posts_in(inspect.getsource(flowd.serve)), 0, 'serve() calls _post itself: send through _forward')
        self.assertGreaterEqual(inspect.getsource(flowd.serve).count('_forward('), 2, 'the flush and the record cap both send through _forward')

    def test_the_detector_sees_a_post_it_is_given(self):
        self.assertEqual(self._posts_in('def f():\n    _post(token, _aggregate(buf))\n'), 1)

    @staticmethod
    def _posts_in(src):
        tree = ast.parse(src)
        return sum(1 for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, 'id', '') == '_post')

    def test_the_body_is_built_inside_the_try(self):
        post = next(n for n in ast.walk(ast.parse(inspect.getsource(flowd))) if isinstance(n, ast.FunctionDef) and n.name == '_post')
        outside = [n for n in post.body if not isinstance(n, ast.Try) for sub in ast.walk(n)
                   if isinstance(sub, ast.Call) and getattr(sub.func, 'attr', '') == 'dumps']
        self.assertEqual(outside, [], 'json.dumps in _post is outside the try again')


class TestHostileDatagrams(unittest.TestCase):
    SEEDS = None

    @classmethod
    def setUpClass(cls):
        cls.SEEDS = [
            flow_parse.build_v5([('10.0.0.5', '8.8.8.8', 44321, 443, 6, 15000, 20), ('10.0.0.6', '1.1.1.1', 5353, 53, 17, 900, 3)]),
            _datagram([(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (1, 4), (2, 4)], records=5, filler=b'\x07'),
            _datagram([(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (1, 8), (2, 8)], ipfix=True, records=5, filler=b'\x07'),
            struct.pack('>II', 5, 1) + b'\xc0\x00\x02\x01' + struct.pack('>IIII', 0, 1, 0, 1) + struct.pack('>II', 2, 8) + bytes(8),
        ]

    @staticmethod
    def _mutate(rng, seed):
        b = bytearray(seed)
        kind = rng.random()
        if kind < 0.35:
            for _ in range(rng.randint(1, 6)):
                b[rng.randrange(len(b))] = rng.randrange(256)
        elif kind < 0.5:
            b = b[:rng.randrange(1, len(b))]
        elif kind < 0.7:
            for _ in range(rng.randint(1, 4)):
                i = rng.randrange(0, max(1, len(b) - 2))
                b[i:i + 2] = b'\xff\xff' if rng.random() < 0.5 else b'\x00\x00'
        elif kind < 0.85:
            b += bytes(rng.randrange(256) for _ in range(rng.randint(1, 400)))
        else:
            b = bytearray(rng.randrange(256) for _ in range(rng.randint(1, 1500)))
        return bytes(b)

    def test_nothing_a_datagram_holds_stops_the_aggregate_or_its_encoding(self):
        rng = random.Random(802)
        with_records = 0
        slowest = 0.0
        for _ in range(2500):
            dg = self._mutate(rng, rng.choice(self.SEEDS))
            t0 = time.perf_counter()
            recs = flow_parse.parse(dg, EXPORTER, flow_parse.TemplateCache())
            slowest = max(slowest, time.perf_counter() - t0)
            if recs:
                with_records += 1
                json.dumps(flowd._aggregate(recs))
        self.assertGreater(with_records, 400, 'the fuzz produced almost no datagram that parses: it measures nothing')
        self.assertLess(slowest, 0.5)


if __name__ == '__main__':
    unittest.main()
