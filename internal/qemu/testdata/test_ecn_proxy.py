#!/usr/bin/env python3
"""Checks the isolated guest-test ECN handshake proxy."""
import socket
import struct
import unittest

from rx_packet_proxy import checksum, ecn_handshake


def packet(source, destination, source_port, destination_port, flags):
    src, dst = socket.inet_aton(source), socket.inet_aton(destination)
    tcp = bytearray(struct.pack('!HHIIBBHHH', source_port, destination_port, 1, 2, 0x50, flags, 4096, 0, 0))
    pseudo = src + dst + struct.pack('!BBH', 0, 6, len(tcp))
    struct.pack_into('!H', tcp, 16, checksum(pseudo + tcp))
    ip = bytearray(struct.pack('!BBHHHBBH4s4s', 0x45, 0, 40, 1, 0, 64, 6, 0, src, dst))
    struct.pack_into('!H', ip, 10, checksum(ip))
    return bytes(12) + b'\x08\x00' + ip + tcp


class ECNProxyTest(unittest.TestCase):
    def test_matched_handshake_only(self):
        guest, metadata = '10.0.2.15', '169.254.169.254'
        syn = packet(guest, metadata, 12345, 80, 0xc2)
        synack = packet(metadata, guest, 80, 12345, 0x12)
        requests = set()
        self.assertEqual(ecn_handshake(synack, False, requests), (synack, False))
        self.assertEqual(ecn_handshake(syn, True, requests), (syn, False))
        out, changed = ecn_handshake(synack, False, requests)
        self.assertTrue(changed)
        self.assertEqual(out[47], 0x52)
        segment = out[34:]
        pseudo = socket.inet_aton(metadata) + socket.inet_aton(guest) + struct.pack('!BBH', 0, 6, len(segment))
        self.assertEqual(checksum(pseudo + segment), 0xffff)
        other = packet(metadata, guest, 80, 12346, 0x12)
        self.assertEqual(ecn_handshake(other, False, requests), (other, False))
        plain_syn = packet(guest, metadata, 12345, 80, 0x02)
        ecn_handshake(plain_syn, True, requests)
        self.assertEqual(ecn_handshake(synack, False, requests), (synack, False))
        self.assertEqual(ecn_handshake(synack[:30], False, requests), (synack[:30], False))


if __name__ == '__main__':
    unittest.main()
