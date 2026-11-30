#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Probe experimental gVNIC PCI, admin, packet and MSI-X paths via qtest."""
import socket
import json
import select
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def main():
    qemu = str(Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory(prefix="pouf-gve-") as tmp:
        qtest, network, bios, qmp = (Path(tmp) / name for name in ("qtest", "network", "bios", "qmp"))
        firmware = bytearray([0xff] * 65536)
        firmware[0xfff0:0xfff4] = bytes([0xfa, 0xf4, 0xeb, 0xfd])
        bios.write_bytes(firmware)
        with (Path(tmp) / "stderr").open("w+") as errfile:
            proc = subprocess.Popen([
                qemu, "-machine", "q35,accel=tcg", "-m", "128", "-nodefaults",
                "-display", "none", "-bios", str(bios),
                "-qtest", "unix:" + str(qtest) + ",server=on,wait=off",
                "-qmp", "unix:" + str(qmp) + ",server=on,wait=off",
                "-netdev", "stream,id=net0,server=on,addr.type=unix,addr.path=" + str(network),
                "-device", "pouf-gve-experimental,netdev=net0,mac=02:00:00:00:00:07"
            ], stdout=subprocess.DEVNULL, stderr=errfile)
            try:
                for _ in range(100):
                    if qtest.exists() and network.exists(): break
                    if proc.poll() is not None:
                        errfile.seek(0)
                        raise RuntimeError("QEMU exited: " + errfile.read())
                    time.sleep(.05)
                with socket.socket(socket.AF_UNIX) as sock, socket.socket(socket.AF_UNIX) as net:
                    sock.settimeout(5)
                    net.settimeout(5)
                    sock.connect(str(qtest))
                    net.connect(str(network))
                    f = sock.makefile("rwb", buffering=0)
                    def call(command):
                        f.write((command + "\n").encode())
                        while True:
                            line = f.readline().decode().strip()
                            if not line: raise RuntimeError("qtest disconnected")
                            if line.startswith("OK"): return line
                            if line.startswith("FAIL"): raise RuntimeError(line)
                    def out(port, value): call(f"outl {port:#x} {value:#x}")
                    def pci(dev, reg):
                        out(0xcf8, 0x80000000 | dev << 11 | reg)
                        return int(call("inl 0xcfc").split()[1], 0)
                    dev = next(i for i in range(32) if pci(i, 0) == 0x00421ae0)
                    def pciwrite(reg, value):
                        out(0xcf8, 0x80000000 | dev << 11 | reg)
                        out(0xcfc, value)
                    bar, msixbar, db = 0xfeb00000, 0xfeb10000, 0xfeb20000
                    pciwrite(0x10, bar); pciwrite(0x14, msixbar); pciwrite(0x18, db)
                    pciwrite(4, pci(dev, 4) | 6)
                    cap = pci(dev, 0x34) & 0xff
                    for _ in range(48):
                        if not cap: raise RuntimeError("MSI-X capability missing")
                        header = pci(dev, cap)
                        if header & 0xff == 0x11: break
                        cap = (header >> 8) & 0xff
                    else: raise RuntimeError("PCI capability loop")
                    table = pci(dev, cap+4)
                    if table & 7 != 1: raise RuntimeError("unexpected MSI-X BAR")
                    tableaddr = msixbar + (table & ~7)
                    for vector in (1, 2, 3, 4):
                        base = tableaddr + 16*vector
                        call(f"writel {base:#x} {0x1a0000+4*(vector-1):#x}")
                        call(f"writel {base+4:#x} 0")
                        call(f"writel {base+8:#x} {0x51+vector:#x}")
                        call(f"writel {base+12:#x} 0")
                    pciwrite(cap, header | (1 << 31))
                    def swap(value): return int.from_bytes(value.to_bytes(4, "big"), "little")
                    def wr(base, off, value): call(f"writel {base+off:#x} {swap(value):#x}")
                    def rd(base, off): return swap(int(call(f"readl {base+off:#x}").split()[1], 0))
                    def write_mem(addr, data): call(f"write {addr:#x} {len(data)} 0x" + data.hex())
                    def read_mem(addr, size): return bytes.fromhex(call(f"read {addr:#x} {size}").split()[1][2:])
                    def p32(buf, off, value): struct.pack_into(">I", buf, off, value)
                    def p64(buf, off, value): struct.pack_into(">Q", buf, off, value)
                    def admin(slot, data):
                        write_mem(0x100000+slot*64, data)
                        wr(bar, 0x14, slot+1)
                        status = struct.unpack_from(">I", read_mem(0x100000+slot*64, 8), 4)[0]
                        if status != 1: raise RuntimeError(f"admin {slot} failed: {status:#x}")
                    if rd(bar, 0x08) != 2 or rd(bar, 0x0c) != 2: raise RuntimeError("queue limits")
                    wr(bar, 0x10, 0x100)
                    write_mem(0x130000, struct.pack(">QQ", 0x180000, 0x190000))
                    for slot in range(2):
                        cmd = bytearray(64); p32(cmd, 0, 3); p32(cmd, 8, slot+1)
                        p32(cmd, 12, 1); p64(cmd, 16, 0x130000+slot*8)
                        admin(slot, cmd)
                    cmd = bytearray(64); p32(cmd, 0, 2); p64(cmd, 8, 0x110000); p64(cmd, 16, 0x120000)
                    p32(cmd, 24, 4); p32(cmd, 28, 4); p32(cmd, 32, 64); p32(cmd, 36, 1); cmd[40] = 2
                    admin(2, cmd)
                    cmd = bytearray(64); p32(cmd, 0, 5); p64(cmd, 16, 0x140000); p64(cmd, 24, 0x150000)
                    p32(cmd, 32, 1); struct.pack_into(">H", cmd, 48, 4)
                    admin(3, cmd)
                    cmd = bytearray(64); p32(cmd, 0, 6); p32(cmd, 20, 1); p64(cmd, 24, 0x160000)
                    p64(cmd, 32, 0x170000); p64(cmd, 40, 0x175000); p32(cmd, 48, 2)
                    struct.pack_into(">HH", cmd, 52, 4, 512); admin(4, cmd)
                    # Set a larger MTU and read the synthetic link speed.
                    cmd = bytearray(64); p32(cmd, 0, 11); p32(cmd, 8, 1)
                    p64(cmd, 16, 2000); admin(5, cmd)
                    cmd = bytearray(64); p32(cmd, 0, 13); p64(cmd, 8, 0x1c0000)
                    admin(6, cmd)
                    if read_mem(0x1c0000, 8) != struct.pack(">Q", 10000): raise RuntimeError("link speed mismatch")
                    # Register a shared stats report with eight driver-owned
                    # entries followed by four device-owned receive counters.
                    write_mem(0x1b0000, bytes([0xa5])*136 + bytes(64))
                    cmd = bytearray(64); p32(cmd, 0, 12); p64(cmd, 8, 200)
                    p64(cmd, 16, 0x1b0000); p64(cmd, 24, 20); admin(7, cmd)
                    cmd = bytearray(64); p32(cmd, 0, 1); p64(cmd, 8, 0x1d0000)
                    p32(cmd, 16, 1); p32(cmd, 20, 4096); admin(8, cmd)
                    discovery = read_mem(0x1d0000, 80)
                    if struct.unpack_from(">H", discovery, 20)[0] != 16 or struct.unpack_from(">HH", discovery, 30) != (3, 80) or struct.unpack_from(">HH", discovery, 52) != (8, 8) or struct.unpack_from(">H", discovery, 64)[0] != 9000 or struct.unpack_from(">HH",discovery,68) != (2,4):
                        raise RuntimeError("jumbo discovery option mismatch")
                    wr(db, 0, 0xa0000000); wr(db, 4, 0xa0000000); wr(db, 24, 1)
                    frame = bytes.fromhex("0200000000070200000000010800") + bytes(range(46))
                    write_mem(0x180000, frame)
                    desc = bytearray(16); desc[3] = 1
                    struct.pack_into(">HH", desc, 4, len(frame), len(frame))
                    write_mem(0x150000, desc); wr(db, 16, 1)
                    def exact(size):
                        result = b""
                        while len(result) < size:
                            chunk = net.recv(size-len(result))
                            if not chunk: raise RuntimeError("network stream closed")
                            result += chunk
                        return result
                    count = struct.unpack(">I", exact(4))[0]
                    if count != len(frame) or exact(count) != frame: raise RuntimeError("TX frame mismatch")
                    # Exercise segmented TX through QEMU's one-frame backend
                    # buffer; later segments must resume without duplicates.
                    packet = bytearray(54 + 2500)
                    packet[:14] = frame[:14]
                    packet[14] = 0x45; packet[22] = 64; packet[23] = 6
                    struct.pack_into(">H", packet, 18, 7)
                    packet[26:34] = bytes([192, 0, 2, 1, 192, 0, 2, 2])
                    struct.pack_into(">I", packet, 38, 1000)
                    packet[46] = 0x50; packet[47] = 0x19
                    packet[54:] = bytes(i % 256 for i in range(2500))
                    write_mem(0x180000, packet)
                    first = bytearray(16); first[:4] = bytes([0x11, 8, 17, 2])
                    struct.pack_into(">HHQ", first, 4, len(packet), 54, 0)
                    second = bytearray(16); second[:2] = bytes([0x20, 7])
                    struct.pack_into(">HHQ", second, 4, 1000, 2500, 54)
                    # Publish only the first descriptor, then the rest. The
                    # device must neither transmit nor consume the partial chain.
                    write_mem(0x150010, first); wr(db, 16, 2)
                    if select.select([net], [], [], .05)[0] or read_mem(0x110000, 4) != struct.pack(">I", 1):
                        raise RuntimeError("partial TX chain was sent or completed")
                    write_mem(0x150020, second); wr(db, 16, 3)
                    payload = bytearray()
                    def csum(data):
                        if len(data) & 1: data += b"\x00"
                        value = sum(struct.unpack(">" + "H"*(len(data)//2), data))
                        while value >> 16: value = (value & 0xffff) + (value >> 16)
                        return value
                    for index, expected in enumerate((1000, 1000, 500)):
                        n = struct.unpack(">I", exact(4))[0]
                        segment = exact(n)
                        if n != 54 + expected or struct.unpack_from(">I", segment, 38)[0] != 1000 + index*1000:
                            raise RuntimeError("TSO segment size or sequence mismatch")
                        if csum(segment[14:34]) != 0xffff:
                            raise RuntimeError("TSO IPv4 checksum mismatch")
                        pseudo = segment[26:34] + bytes([0, 6]) + struct.pack(">H", n-34)
                        if csum(pseudo + segment[34:]) != 0xffff:
                            raise RuntimeError("TSO TCP checksum mismatch")
                        payload.extend(segment[54:])
                    if payload != packet[54:]: raise RuntimeError("TSO payload mismatch")
                    if read_mem(0x110000, 4) != struct.pack(">I", 3): raise RuntimeError("TSO completion counter mismatch")
                    # A frame larger than 1500 bytes must pass after MTU setup.
                    jumbo = bytes(i % 256 for i in range(1600))
                    write_mem(0x180000, jumbo)
                    desc = bytearray(16); desc[3] = 1
                    struct.pack_into(">HH", desc, 4, len(jumbo), len(jumbo))
                    write_mem(0x150030, desc); wr(db, 16, 4)
                    if struct.unpack(">I", exact(4))[0] != len(jumbo) or exact(len(jumbo)) != jumbo:
                        raise RuntimeError("jumbo TX mismatch")
                    # IPv6 TSO with a Destination Options header. The TCP
                    # pseudo-header length must exclude the extension header.
                    ip6 = bytearray(82 + 1200)
                    ip6[:12] = frame[:12]; ip6[12:14] = bytes.fromhex("86dd")
                    ip6[14] = 0x60; ip6[20] = 60; ip6[21] = 64
                    ip6[22:54] = bytes(range(32)); ip6[54] = 6
                    struct.pack_into(">I", ip6, 66, 12345)
                    ip6[74] = 0x50; ip6[75] = 0x19
                    ip6[82:] = bytes(i % 251 for i in range(1200))
                    write_mem(0x180000, ip6)
                    first = bytearray(16); first[:4] = bytes([0x11, 8, 31, 2])
                    struct.pack_into(">HHQ", first, 4, len(ip6), 82, 0)
                    second = bytearray(16); second[:2] = bytes([0x22, 7])
                    struct.pack_into(">HHQ", second, 4, 700, 1200, 82)
                    write_mem(0x150000, first); write_mem(0x150010, second)
                    wr(db, 16, 6)
                    payload6 = bytearray()
                    for index, expected in enumerate((700, 500)):
                        size = struct.unpack(">I", exact(4))[0]
                        segment = exact(size)
                        if size != 82 + expected or struct.unpack_from(">H",segment,18)[0] != size-54 or struct.unpack_from(">I",segment,66)[0] != 12345 + index*700:
                            raise RuntimeError("IPv6 extension TSO headers mismatch")
                        pseudo = segment[22:54] + struct.pack(">I",size-62) + bytes([0,0,0,6])
                        if segment[54:62] != ip6[54:62] or csum(pseudo + segment[62:]) != 0xffff:
                            raise RuntimeError("IPv6 extension TSO checksum mismatch")
                        payload6.extend(segment[82:])
                    if payload6 != ip6[82:] or read_mem(0x110000,4) != struct.pack(">I",6):
                        raise RuntimeError("IPv6 extension TSO payload or completion mismatch")
                    # The stream may deliver a frame larger than the ABI copy
                    # limit. It must be consumed as a drop, not block the next
                    # valid frame behind permanent backpressure.
                    net.sendall(struct.pack(">I", 65536) + bytes(65536))
                    net.sendall(struct.pack(">I", len(frame)) + frame)
                    for _ in range(100):
                        if read_mem(0x17003c, 4) == struct.pack(">HH", len(frame)+2, 1): break
                        time.sleep(.01)
                    else: raise RuntimeError("RX completion timed out")
                    if read_mem(0x190002, len(frame)) != frame: raise RuntimeError("RX frame mismatch")
                    # Receive a jumbo frame across four posted QPL buffers,
                    # including a ring wrap.
                    write_mem(0x175000, struct.pack(">Q", 1536))
                    write_mem(0x175008, struct.pack(">QQQ", 0, 512, 1024))
                    wr(db, 24, 5)
                    large = bytes(i % 256 for i in range(1800))
                    net.sendall(struct.pack(">I", len(large)) + large)
                    for _ in range(100):
                        if read_mem(0x17003c, 4) == struct.pack(">HH", 266, 5): break
                        time.sleep(.01)
                    else: raise RuntimeError("jumbo RX completion timed out")
                    for addr, seq in [(0x17007c, 2), (0x1700bc, 3), (0x1700fc, 4)]:
                        if read_mem(addr, 4) != struct.pack(">HH", 512, 0x2000|seq):
                            raise RuntimeError("chained RX flags or lengths mismatch")
                    if read_mem(0x190002, 510) + read_mem(0x190200, 512) + read_mem(0x190400, 512) + read_mem(0x190600, 266) != large:
                        raise RuntimeError("jumbo RX packet mismatch")
                    # Oversized frames are dropped at the transport and reported
                    # on the periodic timer without overwriting guest counters.
                    net.sendall(struct.pack(">I", 2100) + bytes(2100))
                    for _ in range(100):
                        report = read_mem(0x1b0088, 64)
                        if struct.unpack_from(">IQ", report, 32)[0] == 67 and struct.unpack_from(">Q", report, 40)[0] == 2: break
                        time.sleep(.01)
                    else: raise RuntimeError("periodic NIC stats missing: " + report.hex())
                    if read_mem(0x1b0000, 136) != bytes([0xa5])*136:
                        raise RuntimeError("stats overwrote driver-owned data")
                    # A paused VM must not receive periodic statistics DMA.
                    # Resume must publish the current counters again.
                    with socket.socket(socket.AF_UNIX) as monitor:
                        monitor.settimeout(5)
                        monitor.connect(str(qmp))
                        qmp_file = monitor.makefile("rwb", buffering=0)
                        if "QMP" not in json.loads(qmp_file.readline()):
                            raise RuntimeError("missing QMP greeting")
                        def qmp_command(name):
                            qmp_file.write((json.dumps({"execute": name}) + "\n").encode())
                            while True:
                                reply = json.loads(qmp_file.readline())
                                if "error" in reply:
                                    raise RuntimeError("QMP %s: %s" % (name, reply["error"]))
                                if "return" in reply:
                                    return
                        qmp_command("qmp_capabilities")
                        qmp_command("stop")
                        sentinel = bytes([0x5a])*64
                        write_mem(0x1b0088, sentinel)
                        time.sleep(.15)
                        if read_mem(0x1b0088, 64) != sentinel:
                            raise RuntimeError("stats timer wrote while VM paused")
                        qmp_command("cont")
                        for _ in range(100):
                            if read_mem(0x1b0088, 64) == report:
                                break
                            time.sleep(.01)
                        else:
                            raise RuntimeError("stats timer did not resume")
                    for _ in range(100):
                        if read_mem(0x1a0000, 8) == struct.pack("<II", 0x52, 0x53): break
                        time.sleep(.01)
                    else: raise RuntimeError("MSI-X messages not delivered")
                    # Create a second independent queue pair and route two
                    # distinct flows to their corresponding RX queues.
                    write_mem(0x130010, struct.pack(">QQ", 0x230000, 0x240000))
                    for slot, qid in [(9, 3), (10, 4)]:
                        cmd = bytearray(64); p32(cmd, 0, 3); p32(cmd, 8, qid)
                        p32(cmd, 12, 1); p64(cmd, 16, 0x130010+(qid-3)*8); admin(slot, cmd)
                    cmd=bytearray(64);p32(cmd,0,5);p32(cmd,8,1);p64(cmd,16,0x1e0000)
                    p64(cmd,24,0x1f0000);p32(cmd,32,3);p32(cmd,36,2)
                    struct.pack_into(">H",cmd,48,4);admin(11,cmd)
                    cmd=bytearray(64);p32(cmd,0,6);p32(cmd,8,1);p32(cmd,12,1);p32(cmd,20,3);p64(cmd,24,0x200000)
                    p64(cmd,32,0x201000);p64(cmd,40,0x202000);p32(cmd,48,4)
                    struct.pack_into(">HH",cmd,52,4,512);admin(12,cmd)
                    if read_mem(0x1e0000,8)!=struct.pack(">II",5,1) or read_mem(0x200000,8)!=struct.pack(">II",7,3):
                        raise RuntimeError("second queue resources mismatch")
                    wr(db,8,0xa0000000);wr(db,12,0xa0000000)
                    tx1=bytes.fromhex("0200000000070200000000010800")+bytes(range(46))
                    write_mem(0x230000,tx1)
                    desc=bytearray(16);desc[3]=1;struct.pack_into(">HH",desc,4,len(tx1),len(tx1))
                    write_mem(0x1f0000,desc);wr(db,20,1)
                    if struct.unpack(">I",exact(4))[0]!=len(tx1) or exact(len(tx1))!=tx1:
                        raise RuntimeError("second queue TX mismatch")
                    for _ in range(100):
                        if read_mem(0x110004,4)==struct.pack(">I",1): break
                        time.sleep(.01)
                    else: raise RuntimeError("second queue TX counter missing")
                    # Post a three-segment TSO packet on TX0 and a normal
                    # frame on TX1 in one qtest operation. The backend has
                    # one deferred frame slot, so TX1 must run before TX0's
                    # TSO packet completes; each completion must publish once.
                    write_mem(0x180000, packet)
                    first=bytearray(16);first[:4]=bytes([0x11,8,17,2])
                    struct.pack_into(">HHQ",first,4,len(packet),54,0)
                    second=bytearray(16);second[:2]=bytes([0x20,7])
                    struct.pack_into(">HHQ",second,4,1000,2500,54)
                    write_mem(0x150020,first);write_mem(0x150030,second)
                    write_mem(0x230000,tx1)
                    desc=bytearray(16);desc[3]=1
                    struct.pack_into(">HH",desc,4,len(tx1),len(tx1))
                    write_mem(0x1f0010,desc)
                    write_mem(db+16,struct.pack(">II",8,2))
                    frames=[]
                    for _ in range(4):
                        size=struct.unpack(">I",exact(4))[0]
                        frames.append(exact(size))
                    if frames[1]!=tx1:
                        raise RuntimeError("second TX queue starved by TSO")
                    for index,frame_index in enumerate((0,2,3)):
                        segment=frames[frame_index]
                        size=1000 if index<2 else 500
                        if (len(segment)!=54+size or struct.unpack_from(">I",segment,38)[0]!=1000+index*1000 or
                                segment[54:]!=packet[54+index*1000:54+index*1000+size] or
                                csum(segment[14:34])!=0xffff):
                            raise RuntimeError("multi-queue TSO segment mismatch")
                        pseudo=segment[26:34]+bytes([0,6])+struct.pack(">H",len(segment)-34)
                        if csum(pseudo+segment[34:])!=0xffff:
                            raise RuntimeError("multi-queue TSO checksum mismatch")
                    for _ in range(100):
                        if read_mem(0x110000,8)==struct.pack(">II",8,2): break
                        time.sleep(.01)
                    else: raise RuntimeError("multi-queue TX completion counters missing")
                    print("gVNIC partial TSO rotated to second TX queue")
                    write_mem(0x175008,struct.pack(">Q",0));wr(db,24,6)
                    write_mem(0x202000,struct.pack(">Q",0));wr(db,28,1)
                    def flow_bucket(frame):
                        h=2166136261
                        for value in frame[:12]: h=((h^value)*16777619)&0xffffffff
                        return h&1
                    flows={}
                    for value in range(8):
                        flow_frame=bytes([2,0,0,0,0,value,2,0,0,0,0,7,8,6])+bytes(46)
                        flows[flow_bucket(flow_frame)]=flow_frame
                    if len(flows)!=2: raise RuntimeError("could not construct both flow buckets")
                    for i in (0,1): net.sendall(struct.pack(">I",len(flows[i]))+flows[i])
                    for _ in range(100):
                        if read_mem(0x17007c,4)==struct.pack(">HH",62,6) and read_mem(0x20103c,4)==struct.pack(">HH",62,1): break
                        time.sleep(.01)
                    else: raise RuntimeError("multi-queue RX completion timed out")
                    if read_mem(0x190002,60)!=flows[0] or read_mem(0x240002,60)!=flows[1]:
                        raise RuntimeError("multi-queue RX steering mismatch")
                    for _ in range(100):
                        if read_mem(0x1a0008,8)==struct.pack("<II",0x54,0x55): break
                        time.sleep(.01)
                    else: raise RuntimeError("second queue MSI-X messages missing")
                    # Program a standard Toeplitz key and steer every bucket
                    # to RX1, then update the table to steer the same flow to RX0.
                    key=bytes.fromhex("6d5a56da255b0ec24167253d43a38fb0d0ca2bcbae7b30b477cb2da38030f20c6a42b73bbeac01fa")
                    write_mem(0x250000,key);write_mem(0x251000,struct.pack(">I",1)*128)
                    rss=bytearray(64);p32(rss,0,10);struct.pack_into(">H",rss,8,0x1ff);rss[10]=1
                    struct.pack_into(">HH",rss,12,40,128);p64(rss,16,0x250000);p64(rss,24,0x251000)
                    admin(13,rss)
                    packet=bytearray(54);packet[12:14]=bytes.fromhex("0800");packet[14]=0x45;packet[23]=6
                    struct.pack_into(">H",packet,16,40);packet[26:38]=bytes([66,9,149,187,161,142,100,80,10,234,6,230]);packet[46]=0x50
                    write_mem(0x202008,struct.pack(">Q",512));wr(db,28,2)
                    net.sendall(struct.pack(">I",len(packet))+packet)
                    for _ in range(100):
                        desc=read_mem(0x201040,64)
                        if struct.unpack_from(">H",desc,62)[0] == 0x282: break
                        time.sleep(.01)
                    else: raise RuntimeError("RSS RX1 completion timed out")
                    if struct.unpack_from(">I",desc,48)[0]!=0x51ccc178 or read_mem(0x240202,len(packet))!=packet:
                        raise RuntimeError("RSS RX1 hash or packet mismatch")
                    # RX1 has no remaining buffers. The table update must
                    # release an already queued packet to the ready RX0.
                    write_mem(0x175010,struct.pack(">Q",512));wr(db,24,7)
                    net.sendall(struct.pack(">I",len(packet))+packet)
                    time.sleep(.05)
                    write_mem(0x251000,struct.pack(">I",0)*128);admin(14,rss)
                    for _ in range(100):
                        desc=read_mem(0x170080,64)
                        if struct.unpack_from(">H",desc,62)[0] == 0x287: break
                        time.sleep(.01)
                    else: raise RuntimeError("RSS RX0 completion timed out")
                    if struct.unpack_from(">I",desc,48)[0]!=0x51ccc178 or read_mem(0x190202,len(packet))!=packet:
                        raise RuntimeError("RSS RX0 hash or packet mismatch")
                    wr(bar, 0x10, 0)
                    if rd(bar, 0x18) != 0: raise RuntimeError("reset retained admin counter")
                    # A reset must revoke the timer's guest-memory access.
                    write_mem(0x1b0088, bytes([0x5a])*64)
                    time.sleep(.08)
                    if read_mem(0x1b0088, 64) != bytes([0x5a])*64:
                        raise RuntimeError("stats timer survived reset")
                    # Reinitialize in raw DMA mode without registering page lists.
                    wr(bar, 0x10, 0x100)
                    cmd=bytearray(64);p32(cmd,0,2);p64(cmd,8,0x110000);p64(cmd,16,0x120000)
                    p32(cmd,24,4);p32(cmd,28,4);p32(cmd,32,64);p32(cmd,36,1);cmd[40]=1;admin(0,cmd)
                    cmd=bytearray(64);p32(cmd,0,5);p64(cmd,16,0x140000);p64(cmd,24,0x150000)
                    p32(cmd,32,0xffffffff);struct.pack_into(">H",cmd,48,4);admin(1,cmd)
                    cmd=bytearray(64);p32(cmd,0,6);p32(cmd,20,1);p64(cmd,24,0x160000)
                    p64(cmd,32,0x170000);p64(cmd,40,0x175000);p32(cmd,48,0xffffffff)
                    struct.pack_into(">HH",cmd,52,4,512);admin(2,cmd)
                    write_mem(0x180000,frame)
                    rawtx=bytearray(16);rawtx[3]=1;struct.pack_into(">HHQ",rawtx,4,len(frame),len(frame),0x180000)
                    write_mem(0x150000,rawtx);wr(db,16,1)
                    if struct.unpack(">I",exact(4))[0] != len(frame) or exact(len(frame)) != frame:
                        raise RuntimeError("raw DMA TX mismatch")
                    write_mem(0x175000,struct.pack(">Q",0x190000));write_mem(0x170000,bytes(64))
                    wr(db,24,1);net.sendall(struct.pack(">I",len(frame))+frame)
                    for _ in range(100):
                        if read_mem(0x17003c,4)==struct.pack(">HH",len(frame)+2,1): break
                        time.sleep(.01)
                    else: raise RuntimeError("raw DMA RX completion timed out")
                    if read_mem(0x190002,len(frame))!=frame: raise RuntimeError("raw DMA RX mismatch")
                    udp = bytes.fromhex("020000000007020000000001080045000021123400004011e494c0000201c000020204d2162e000d1cfe68656c6c6f")
                    write_mem(0x175008,struct.pack(">Q",0x191000));write_mem(0x170040,bytes(64));wr(db,24,2)
                    net.sendall(struct.pack(">I",len(udp))+udp)
                    for _ in range(100):
                        if read_mem(0x17007c,4)==struct.pack(">HH",len(udp)+2,2): break
                        time.sleep(.01)
                    else: raise RuntimeError("raw UDP checksum RX timed out")
                    if read_mem(0x17007a,2)!=bytes.fromhex("7bdd") or read_mem(0x191002,len(udp))!=udp:
                        raise RuntimeError("raw RX checksum mismatch")
                    vlan=bytes.fromhex("02000000000702000000000181000064080045000021123400004011e494c0000201c000020204d2162e000d1cfe68656c6c6f")
                    ext=bytes.fromhex("02000000000702000000000186dd600000000015004020010db800000000000000000000000120010db8000000000000000000000002110000000000000004d2162e000d458d68656c6c6f")
                    for index, packet, checksum in ((2,vlan,0x8441),(3,ext,0x7137)):
                        addr=0x192000+(index-2)*0x1000
                        write_mem(0x175000+8*index,struct.pack(">Q",addr));write_mem(0x170000+64*index,bytes(64));wr(db,24,index+1)
                        net.sendall(struct.pack(">I",len(packet))+packet)
                        for _ in range(100):
                            if read_mem(0x17003c+64*index,4)==struct.pack(">HH",len(packet)+2,index+1): break
                            time.sleep(.01)
                        else: raise RuntimeError("VLAN or IPv6 extension RX timed out")
                        if read_mem(0x17003a+64*index,2)!=struct.pack(">H",checksum) or read_mem(addr+2,len(packet))!=packet:
                            raise RuntimeError("VLAN or IPv6 extension RX checksum mismatch")
                    wr(bar, 0x10, 0)
                    print("gVNIC PCI discovery, admin DMA, MSI-X, TX/RX, raw DMA, jumbo MTU, multi-queue RSS, TSO, link speed, stats and reset passed")
            finally:
                proc.terminate()
                try: proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill(); proc.wait()


def probe_many(qemu, pairs):
    with tempfile.TemporaryDirectory(prefix="pouf-gve-four-") as tmp:
        qtest, network, bios = (Path(tmp) / name for name in ("qtest", "network", "bios"))
        firmware = bytearray([0xff] * 65536); firmware[0xfff0:0xfff4] = bytes([0xfa,0xf4,0xeb,0xfd]); bios.write_bytes(firmware)
        with (Path(tmp) / "stderr").open("w+") as errfile:
            proc = subprocess.Popen([qemu,"-machine","q35,accel=tcg","-m","128","-nodefaults","-display","none","-bios",str(bios),
                "-qtest","unix:"+str(qtest)+",server=on,wait=off","-netdev","stream,id=net0,server=on,addr.type=unix,addr.path="+str(network),
                "-device",f"pouf-gve-experimental,netdev=net0,mac=02:00:00:00:00:07,queue-pairs={pairs}"],stdout=subprocess.DEVNULL,stderr=errfile)
            try:
                for _ in range(100):
                    if qtest.exists() and network.exists(): break
                    if proc.poll() is not None:
                        errfile.seek(0); raise RuntimeError("multi-queue QEMU exited: "+errfile.read())
                    time.sleep(.05)
                with socket.socket(socket.AF_UNIX) as sock, socket.socket(socket.AF_UNIX) as net:
                    sock.settimeout(5);net.settimeout(5);sock.connect(str(qtest));net.connect(str(network));f=sock.makefile("rwb",buffering=0)
                    def call(cmd):
                        f.write((cmd+"\n").encode())
                        while True:
                            line=f.readline().decode().strip()
                            if not line: raise RuntimeError("multi-queue qtest disconnected")
                            if line.startswith("OK"): return line
                            if line.startswith("FAIL"): raise RuntimeError(line)
                    def out(p,v): call(f"outl {p:#x} {v:#x}")
                    def pci(d,r): out(0xcf8,0x80000000|d<<11|r);return int(call("inl 0xcfc").split()[1],0)
                    dev=next(i for i in range(32) if pci(i,0)==0x00421ae0)
                    def pciwrite(r,v): out(0xcf8,0x80000000|dev<<11|r);out(0xcfc,v)
                    bar,msix,db=0xfeb00000,0xfeb10000,0xfeb20000
                    pciwrite(0x10,bar);pciwrite(0x14,msix);pciwrite(0x18,db);pciwrite(4,pci(dev,4)|6)
                    cap=pci(dev,0x34)&255
                    while cap and pci(dev,cap)&255!=0x11: cap=(pci(dev,cap)>>8)&255
                    if not cap: raise RuntimeError("multi-queue MSI-X missing")
                    header=pci(dev,cap);table=pci(dev,cap+4)
                    tableaddr=msix+(table&~7)+2*pairs*16
                    call(f"writel {tableaddr:#x} 0x1a0000");call(f"writel {tableaddr+4:#x} 0");call(f"writel {tableaddr+8:#x} 0x78");call(f"writel {tableaddr+12:#x} 0")
                    pciwrite(cap,header|(1<<31))
                    def swap(v):return int.from_bytes(v.to_bytes(4,"big"),"little")
                    def wr(base,off,v):call(f"writel {base+off:#x} {swap(v):#x}")
                    def rd(base,off):return swap(int(call(f"readl {base+off:#x}").split()[1],0))
                    def write(addr,data):call(f"write {addr:#x} {len(data)} 0x"+data.hex())
                    def read(addr,n):return bytes.fromhex(call(f"read {addr:#x} {n}").split()[1][2:])
                    def p32(b,o,v):struct.pack_into(">I",b,o,v)
                    def p64(b,o,v):struct.pack_into(">Q",b,o,v)
                    def admin(i,b):
                        write(0x100000+i*64,b);wr(bar,0x14,i+1)
                        if struct.unpack_from(">I",read(0x100000+i*64,8),4)[0]!=1:raise RuntimeError("multi-queue admin failed")
                    if rd(bar,8)!=pairs or rd(bar,12)!=pairs:raise RuntimeError("multi-queue limit mismatch")
                    wr(bar,0x10,0x100)
                    cmd=bytearray(64);p32(cmd,0,2);p64(cmd,8,0x110000);p64(cmd,16,0x120000)
                    p32(cmd,24,2*pairs);p32(cmd,28,2*pairs);p32(cmd,32,64);p32(cmd,36,1);cmd[40]=1;admin(0,cmd)
                    cmd=bytearray(64);p32(cmd,0,5);p32(cmd,8,pairs-1);p64(cmd,16,0x140000);p64(cmd,24,0x150000)
                    p32(cmd,32,0xffffffff);p32(cmd,36,pairs-1);struct.pack_into(">H",cmd,48,4);admin(1,cmd)
                    cmd=bytearray(64);p32(cmd,0,6);p32(cmd,8,pairs-1);p32(cmd,12,pairs-1);p32(cmd,20,2*pairs-1)
                    p64(cmd,24,0x160000);p64(cmd,32,0x170000);p64(cmd,40,0x175000);p32(cmd,48,0xffffffff)
                    struct.pack_into(">HH",cmd,52,4,512);admin(2,cmd)
                    if struct.unpack(">II",read(0x140000,8))!=(3*pairs-1,pairs-1) or struct.unpack(">II",read(0x160000,8))!=(4*pairs-1,2*pairs-1):raise RuntimeError("multi-queue resource indices")
                    frame=bytes.fromhex("0200000000070200000000010800")+bytes(range(46));write(0x180000,frame)
                    desc=bytearray(16);desc[3]=1;struct.pack_into(">HHQ",desc,4,len(frame),len(frame),0x180000)
                    write(0x150000,desc);wr(db,4*(3*pairs-1),1)
                    def exact(n):
                        b=b""
                        while len(b)<n:
                            part=net.recv(n-len(b))
                            if not part:raise RuntimeError("multi-queue network closed")
                            b+=part
                        return b
                    if struct.unpack(">I",exact(4))[0]!=len(frame) or exact(len(frame))!=frame:raise RuntimeError("highest-queue TX mismatch")
                    write(0x175000,struct.pack(">Q",0x190000));wr(db,4*(2*pairs-1),0xa0000000);wr(db,4*(4*pairs-1),1)
                    net.sendall(struct.pack(">I",len(frame))+frame)
                    for _ in range(100):
                        if read(0x17003c,4)==struct.pack(">HH",len(frame)+2,1):break
                        time.sleep(.01)
                    else:raise RuntimeError("highest-queue RX timeout")
                    if read(0x190002,len(frame))!=frame:raise RuntimeError("highest-queue RX mismatch")
                    for _ in range(100):
                        if int(call("readl 0x1a0000").split()[1],0)==0x78:break
                        time.sleep(.01)
                    else:raise RuntimeError("highest-queue MSI-X timeout")
                    print(f"gVNIC {pairs}-queue discovery, queue {pairs-1} TX/RX and MSI-X passed")
            finally:
                proc.terminate()
                try:proc.wait(timeout=5)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()

if __name__ == "__main__":
    main()
    probe_many(str(Path(sys.argv[1]).resolve()), 4)
    probe_many(str(Path(sys.argv[1]).resolve()), 8)
