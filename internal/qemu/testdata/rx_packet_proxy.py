#!/usr/bin/env python3
"""Test-only QEMU wrapper that injects checksum probes into the isolated link."""
import os
import select
import socket
import struct
import sys
import time

MARKER = b"POUF_RX_CSUM_PROBE_v1"
RSS_MARKER = b"POUF_RX_RSS_PROBE_v1"


def checksum(data):
    if len(data) & 1:
        data += b"\0"
    value = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while value >> 16:
        value = (value & 0xffff) + (value >> 16)
    return (~value) & 0xffff or 0xffff


def ecn_handshake(frame, from_guest, requests):
    """Add ECN negotiation only to replies for marked metadata SYNs."""
    if len(frame) < 54 or frame[12:14] != b'\x08\x00':
        return frame, False
    ip = 14
    ihl = (frame[ip] & 15) * 4
    total = struct.unpack_from('!H', frame, ip + 2)[0]
    if frame[ip] >> 4 != 4 or ihl < 20 or total < ihl + 20 or ip + total > len(frame) or frame[ip + 9] != 6 or struct.unpack_from('!H', frame, ip + 6)[0] & 0x3fff:
        return frame, False
    tcp = ip + ihl
    ports = struct.unpack_from('!HH', frame, tcp)
    src, dst = frame[ip + 12:ip + 16], frame[ip + 16:ip + 20]
    flags = frame[tcp + 13]
    metadata = socket.inet_aton('169.254.169.254')
    if from_guest:
        if dst == metadata and ports[1] == 80 and flags & 0x12 == 0x02:
            key = (src, ports[0])
            requests.discard(key)
            if flags & 0xc0 == 0xc0 and len(requests) < 1024:
                requests.add(key)
        return frame, False
    if src != metadata or ports[0] != 80 or (dst, ports[1]) not in requests or flags & 0x12 != 0x12:
        return frame, False
    out = bytearray(frame)
    out[tcp + 13] |= 0x40
    out[tcp + 16:tcp + 18] = b'\0\0'
    segment = bytes(out[tcp:ip + total])
    pseudo = src + dst + struct.pack('!BBH', 0, 6, len(segment))
    struct.pack_into('!H', out, tcp + 16, checksum(pseudo + segment))
    return bytes(out), True


def injected_frames():
    dst_mac = bytes.fromhex("525400123456")
    src_mac = bytes.fromhex("525400123401")
    src6 = socket.inet_pton(socket.AF_INET6, "fd42:7075:6666::1")
    dst6 = socket.inet_pton(socket.AF_INET6, "fd42:7075:6666::2")
    payload6 = b"pouf-ipv6-extension"
    udp6 = struct.pack("!HHHH", 41001, 41002, 8 + len(payload6), 0) + payload6
    udp6 = udp6[:6] + struct.pack("!H", checksum(src6 + dst6 + struct.pack("!I3xB", len(udp6), 17) + udp6)) + udp6[8:]
    hop = bytes([17, 0, 0, 0, 0, 0, 0, 0])
    ip6 = struct.pack("!IHBB16s16s", 6 << 28, len(hop) + len(udp6), 0, 64, src6, dst6)
    ipv6 = dst_mac + src_mac + bytes.fromhex("86dd") + ip6 + hop + udp6

    src4 = socket.inet_aton("198.18.0.1")
    dst4 = socket.inet_aton("198.18.0.2")
    payload4 = b"pouf-vlan-ipv4"
    udp4 = struct.pack("!HHHH", 41003, 41004, 8 + len(payload4), 0) + payload4
    udp4 = udp4[:6] + struct.pack("!H", checksum(src4 + dst4 + struct.pack("!BBH", 0, 17, len(udp4)) + udp4)) + udp4[8:]
    ip4 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp4), 1, 0, 64, 17, 0, src4, dst4)
    ip4 = ip4[:10] + struct.pack("!H", checksum(ip4)) + ip4[12:]
    vlan = dst_mac + src_mac + bytes.fromhex("810000640800") + ip4 + udp4
    return ipv6, vlan


def rss_frames():
    dst_mac = bytes.fromhex("525400123456")
    src_mac = bytes.fromhex("525400123401")
    dst = socket.inet_aton("198.19.0.2")
    for index in range(128):
        src = bytes([198, 19, 0, index + 3])
        payload = b"pouf-rss-" + struct.pack("!H", index)
        udp = struct.pack("!HHHH", 42000 + index, 43000 + index, 8 + len(payload), 0) + payload
        udp = udp[:6] + struct.pack("!H", checksum(src + dst + struct.pack("!BBH", 0, 17, len(udp)) + udp)) + udp[8:]
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), index, 0, 64, 17, 0, src, dst)
        ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
        yield dst_mac + src_mac + bytes.fromhex("0800") + ip + udp


def relay(listener, original):
    guest, _ = listener.accept()
    backend = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    backend.connect(original)
    buffers = {guest: bytearray(), backend: bytearray()}
    injected = False
    rss_injected = set()
    ecn_requests = set()
    ecn_reported = False
    while True:
        ready, _, _ = select.select([guest, backend], [], [], 30)
        if not ready:
            continue
        for source in ready:
            data = source.recv(65536)
            if not data:
                return
            buf = buffers[source]
            buf.extend(data)
            while len(buf) >= 4:
                size = struct.unpack_from("!I", buf)[0]
                if size < 14 or size > 65535:
                    raise ValueError("invalid network frame")
                if len(buf) < size + 4:
                    break
                frame = bytes(buf[4:size + 4])
                del buf[:size + 4]
                if os.getenv('POUF_TEST_ENA_ECN_PROXY') == '1':
                    frame, modified = ecn_handshake(frame, source is guest, ecn_requests)
                    if modified and not ecn_reported:
                        print('pouf test proxy negotiated ECN for metadata', file=sys.stderr, flush=True)
                        ecn_reported = True
                target = backend if source is guest else guest
                target.sendall(struct.pack("!I", size) + frame)
                if source is guest and not injected and MARKER in frame:
                    for extra in injected_frames():
                        guest.sendall(struct.pack("!I", len(extra)) + extra)
                        corrupt = bytearray(extra)
                        corrupt[-1] ^= 1
                        guest.sendall(struct.pack("!I", len(corrupt)) + corrupt)
                    injected = True
                if source is guest:
                    offset = frame.find(RSS_MARKER)
                    stage = frame[offset + len(RSS_MARKER):offset + len(RSS_MARKER) + 1] if offset >= 0 else b""
                    if stage in (b"0", b"1") and stage not in rss_injected:
                        for extra in rss_frames():
                            guest.sendall(struct.pack("!I", len(extra)) + extra)
                            time.sleep(0.002)
                        rss_injected.add(stage)


def main():
    qemu = os.environ["POUF_TEST_REAL_QEMU"]
    args = sys.argv[1:]
    index = next((i for i, arg in enumerate(args) if arg.startswith("stream,id=pouf-net,") and "addr.path=network.sock" in arg), None)
    if index is None:
        os.execvp(qemu, [qemu] + args)
    original = "network.sock"
    proxy = "pouf-rx-probe.sock"
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(proxy)
    listener.listen(1)
    pid = os.fork()
    if pid == 0:
        try:
            relay(listener, original)
        except Exception as exc:
            print("RX test proxy:", exc, file=sys.stderr, flush=True)
            os._exit(1)
        os._exit(0)
    listener.close()
    args[index] = args[index].replace("addr.path=network.sock", "addr.path=" + proxy)
    os.execvp(qemu, [qemu] + args)


if __name__ == "__main__":
    main()
