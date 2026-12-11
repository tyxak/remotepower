"""8.0.4 sweep: NetFlow v9 field types with the high bit set, and an IPFIX vendor field that has a standard field's number."""
import ipaddress
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'flow'))
import flow_parse  # noqa: E402

# (type, length, value) for one TCP flow of 4000 bytes
_FLOW = [(8, 4, ipaddress.IPv4Address('192.0.2.1').packed), (12, 4, ipaddress.IPv4Address('198.51.100.7').packed),
         (11, 2, struct.pack('!H', 443)), (4, 1, b'\x06'), (1, 4, struct.pack('!I', 4000))]


def _flowset(set_id, body):
    return struct.pack('!HH', set_id, len(body) + 4) + body


def _v9(fields):
    tmpl = struct.pack('!HH', 256, len(fields)) + b''.join(struct.pack('!HH', t, n) for t, n, _v in fields)
    data = b''.join(v for _t, _n, v in fields)
    return struct.pack('!HHIIII', 9, 2, 0, 0, 0, 1) + _flowset(0, tmpl) + _flowset(256, data)


def _ipfix(fields):
    """A field type with the high bit set gets the enterprise number 29305 (the reverse direction of a biflow)."""
    tmpl = struct.pack('!HH', 256, len(fields))
    for t, n, _v in fields:
        tmpl += struct.pack('!HH', t, n) + (struct.pack('!I', 29305) if t & 0x8000 else b'')
    sets = _flowset(2, tmpl) + _flowset(256, b''.join(v for _t, _n, v in fields))
    return struct.pack('!HHIII', 10, 16 + len(sets), 0, 0, 1) + sets


def _read(datagram):
    return flow_parse.parse(datagram, '203.0.113.5', flow_parse.TemplateCache())


class TestFieldTypesWithTheHighBit(unittest.TestCase):

    def test_a_v9_template_with_cisco_asa_fields_stays_aligned(self):
        asa = [(33000, 12, bytes(12)), (40000, 20, bytes(20)), (33002, 2, bytes(2))]
        got = _read(_v9(asa + _FLOW))
        self.assertEqual([(r['src'], r['dst'], r['dport'], r['bytes']) for r in got], [('192.0.2.1', '198.51.100.7', 443, 4000)])

    def test_an_ipfix_vendor_field_is_not_the_standard_field_of_the_same_number(self):
        reverse = [(0x8000 | 1, 4, struct.pack('!I', 7))]
        got = _read(_ipfix(_FLOW + reverse))
        self.assertEqual([r['bytes'] for r in got], [4000])


if __name__ == '__main__':
    unittest.main()
