#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise the experimental ENA PCI/MMIO/admin path with QEMU qtest."""
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

def main():
    qemu = str(Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory(prefix="pouf-ena-") as tmp:
        sockpath = Path(tmp) / "qtest"
        netpath = Path(tmp) / "network"
        bios = Path(tmp) / "halt.bin"
        firmware = bytearray([0xff] * 65536)
        firmware[0xfff0:0xfff4] = bytes([0xfa, 0xf4, 0xeb, 0xfd])
        bios.write_bytes(firmware)
        errfile = (Path(tmp) / "stderr").open("w+")
        proc = subprocess.Popen([
            qemu, "-machine", "q35,accel=tcg", "-m", "128", "-nodefaults",
            "-display", "none", "-bios", str(bios), "-qtest",
            "unix:" + str(sockpath) + ",server=on,wait=off",
            "-netdev", "stream,id=net0,server=on,addr.type=unix,addr.path=" + str(netpath),
            "-device", "pouf-ena-experimental,netdev=net0,mac=02:00:00:00:00:07"
        ], stdout=subprocess.DEVNULL, stderr=errfile)
        try:
            for _ in range(100):
                if sockpath.exists(): break
                if proc.poll() is not None:
                    errfile.seek(0)
                    raise RuntimeError("QEMU exited: " + errfile.read())
                time.sleep(.05)
            with socket.socket(socket.AF_UNIX) as sock, socket.socket(socket.AF_UNIX) as net:
                sock.settimeout(5)
                net.settimeout(5)
                sock.connect(str(sockpath))
                net.connect(str(netpath))
                f=sock.makefile("rwb",buffering=0)
                def call(command):
                    f.write((command+"\n").encode())
                    while True:
                        line=f.readline().decode().strip()
                        if not line: raise RuntimeError("qtest disconnected")
                        if line.startswith("OK"): return line
                        if line.startswith("FAIL"): raise RuntimeError(line)
                def out(port,value): call(f"outl {port:#x} {value:#x}")
                def pci(dev,reg):
                    out(0xcf8,0x80000000|dev<<11|reg)
                    return int(call("inl 0xcfc").split()[1],0)
                dev=next(i for i in range(32) if pci(i,0)==0xec201d0f)
                def pciwrite(reg,value):
                    out(0xcf8,0x80000000|dev<<11|reg)
                    out(0xcfc,value)
                bar=0xfeb00000
                pciwrite(0x10,bar)
                msixbar=0xfeb10000
                pciwrite(0x14,msixbar)
                pciwrite(4,pci(dev,4)|6)
                cap=pci(dev,0x34)&0xff
                for _ in range(48):
                    if cap == 0: raise RuntimeError("MSI-X capability missing")
                    header=pci(dev,cap)
                    if header&0xff==0x11: break
                    cap=(header>>8)&0xff
                else: raise RuntimeError("PCI capability loop")
                table=pci(dev,cap+4)
                if table&7 != 1: raise RuntimeError("unexpected MSI-X BAR")
                tableaddr=msixbar+(table&~7)
                call(f"writel {tableaddr:#x} 0x190000")
                call(f"writel {tableaddr+4:#x} 0")
                call(f"writel {tableaddr+8:#x} 0x51")
                call(f"writel {tableaddr+12:#x} 0")
                pciwrite(cap,header|(1<<31))
                def wr(off,v): call(f"writel {bar+off:#x} {v:#x}")
                def rd(off): return int(call(f"readl {bar+off:#x}").split()[1],0)
                if rd(0x58)&1 == 0: raise RuntimeError("device not ready")
                wr(0x10,0x100000);wr(0x20,0x110000)
                wr(0x18,(64<<16)|8);wr(0x28,(64<<16)|8)
                wr(0x4c,0)
                request=bytearray(64)
                request[0]=0x34;request[1]=0x02
                request[2]=8;request[3]=1;request[17]=1
                call("write 0x100000 64 0x"+request.hex())
                wr(0x2c,1)
                completion=bytes.fromhex(call("read 0x110000 64").split()[1][2:])
                if completion[:4]!=bytes([0x34,0x02,0,1]) or completion[32:38]!=bytes([2,0,0,0,0,7]):
                    raise RuntimeError("bad admin completion: "+completion.hex())
                if not (struct.unpack_from("<I",completion,16)[0] & (1<<28)):
                    raise RuntimeError("host attributes feature not advertised")
                if not (struct.unpack_from("<I",completion,16)[0] & (1<<27)):
                    raise RuntimeError("link configuration feature not advertised")
                if not (struct.unpack_from("<I",completion,16)[0] & (1<<3)):
                    raise RuntimeError("hardware hints feature not advertised")
                if not (struct.unpack_from("<I",completion,16)[0] & (1<<7)):
                    raise RuntimeError("extended queue limits not advertised")
                if rd(0x30)!=1: raise RuntimeError("CQ tail did not advance")
                for _ in range(100):
                    message=int(call("readl 0x190000").split()[1],0)
                    if message==0x51: break
                    time.sleep(.01)
                else:
                    raise RuntimeError(f"admin MSI-X write not delivered: {message:#x}")
                def write_mem(addr,data):
                    call(f"write {addr:#x} {len(data)} 0x"+data.hex())
                def read_mem(addr,size):
                    return bytes.fromhex(call(f"read {addr:#x} {size}").split()[1][2:])
                def admin(index,cmd):
                    slot=index%8;phase=1 if (index//8)%2==0 else 0
                    cmd[3]=(cmd[3]&~1)|phase
                    write_mem(0x100000+slot*64,cmd)
                    wr(0x2c,index+1)
                    reply=read_mem(0x110000+slot*64,64)
                    if reply[2]!=0 or reply[3]!=phase:
                        raise RuntimeError("admin command failed: "+reply.hex())
                    return reply
                # Place both completion rings across page boundaries; the
                # submission rings remain page-aligned.
                txcq=bytearray(64);txcq[2]=3;txcq[3]=1;txcq[5]=2
                struct.pack_into("<H",txcq,6,2);struct.pack_into("<I",txcq,12,0x130ff8)
                admin(1,txcq)
                txsq=bytearray(64);txsq[2]=1;txsq[3]=1;txsq[4]=0x20;txsq[6]=txsq[7]=1
                struct.pack_into("<H",txsq,10,2);struct.pack_into("<I",txsq,12,0x120000)
                admin(2,txsq)
                frame=bytes.fromhex("0200000000070200000000010800")+bytes(range(46))
                tx=bytearray(16)
                struct.pack_into("<I",tx,0,len(frame)|(1<<24)|(1<<26)|(1<<27)|(1<<28))
                struct.pack_into("<I",tx,4,17<<22);struct.pack_into("<I",tx,8,0x140000)
                write_mem(0x140000,frame);write_mem(0x120000,tx)
                wr(0x1000,1)
                def recv_exact(size):
                    data=b""
                    while len(data)<size:
                        part=net.recv(size-len(data))
                        if not part: raise RuntimeError("network stream closed")
                        data+=part
                    return data
                try:
                    count=struct.unpack(">I",recv_exact(4))[0]
                except TimeoutError as exc:
                    errfile.flush()
                    errfile.seek(0)
                    raise RuntimeError("TX timed out, completion=" + read_mem(0x130ff8,8).hex() + "; stderr=" + errfile.read()[-4000:]) from exc
                if count!=len(frame) or recv_exact(count)!=frame:
                    raise RuntimeError("TX frame mismatch")
                if read_mem(0x130ff8,4)!=bytes([17,0,0,1]):
                    raise RuntimeError("TX completion mismatch")
                # Two frames submitted together must survive one-slot deferred
                # backend backpressure, including submission-ring phase wrap.
                for slot,phase,request_id in [(1,1,18),(0,0,19)]:
                    tx=bytearray(16)
                    struct.pack_into("<I",tx,0,len(frame)|(phase<<24)|(1<<26)|(1<<27)|(1<<28))
                    struct.pack_into("<I",tx,4,request_id<<22)
                    struct.pack_into("<I",tx,8,0x140000)
                    write_mem(0x120000+slot*16,tx)
                wr(0x1000,3)
                for _ in range(2):
                    count=struct.unpack(">I",recv_exact(4))[0]
                    if count!=len(frame) or recv_exact(count)!=frame:
                        raise RuntimeError("backpressured TX mismatch")
                for _ in range(100):
                    if read_mem(0x130ff8,4)==bytes([19,0,0,0]): break
                    time.sleep(.01)
                else: raise RuntimeError("wrapped TX completion timed out")
                # An extended metadata descriptor may precede a data
                # descriptor across a ring phase wrap.
                udp=bytearray(47);udp[:14]=frame[:14];udp[14]=0x45;udp[22]=64;udp[23]=17
                struct.pack_into(">H",udp,16,33)
                udp[26:34]=bytes([192,0,2,1,192,0,2,2])
                struct.pack_into(">HHHH",udp,34,1234,5678,13,0);udp[42:]=b"hello"
                write_mem(0x140000,udp)
                meta=bytearray(16)
                struct.pack_into("<I",meta,0,(1<<14)|(1<<20)|(1<<21)|(1<<23)|(1<<26))
                struct.pack_into("<I",meta,8,20|(14<<8)|(2<<16))
                tx=bytearray(16)
                struct.pack_into("<I",tx,0,len(udp)|(1<<24)|(1<<27)|(1<<28))
                struct.pack_into("<I",tx,4,(20<<22)|8|(13<<8)|(1<<13)|(1<<14))
                struct.pack_into("<I",tx,8,0x140000)
                write_mem(0x120010,meta);write_mem(0x120000,tx);wr(0x1000,5)
                count=struct.unpack(">I",recv_exact(4))[0]
                sent=recv_exact(count)
                if count!=len(udp) or sent[24:26]!=bytes.fromhex("f6c8") or sent[40:42]!=bytes.fromhex("1cfe"):
                    raise RuntimeError("ENA TX checksum mismatch: "+sent.hex())
                packet=bytearray(54+2500)
                packet[:14]=frame[:14];packet[14]=0x45;packet[22]=64;packet[23]=6
                struct.pack_into(">H",packet,18,7);packet[26:34]=bytes([192,0,2,1,192,0,2,2])
                struct.pack_into(">I",packet,38,1000);packet[46]=0x50;packet[47]=0x19
                packet[54:]=bytes(i%256 for i in range(2500))
                write_mem(0x140000,packet)
                meta=bytearray(16)
                struct.pack_into("<I",meta,0,(1<<14)|(1<<20)|(1<<21)|(1<<23)|(1<<24)|(1<<26))
                struct.pack_into("<I",meta,8,20|(14<<8)|(5<<16)|(1000<<22))
                tx=bytearray(16)
                struct.pack_into("<I",tx,0,len(packet)|(1<<27)|(1<<28))
                struct.pack_into("<I",tx,4,(21<<22)|8|(12<<8)|(1<<7)|(1<<13)|(1<<14))
                struct.pack_into("<I",tx,8,0x140000)
                write_mem(0x120010,meta);write_mem(0x120000,tx);wr(0x1000,7)
                def csum(data):
                    if len(data)&1: data+=b"\x00"
                    value=sum(struct.unpack(">"+"H"*(len(data)//2),data))
                    while value>>16: value=(value&0xffff)+(value>>16)
                    return value
                payload=bytearray()
                for index,expected in enumerate((1000,1000,500)):
                    size=struct.unpack(">I",recv_exact(4))[0]
                    segment=recv_exact(size)
                    if size!=54+expected or struct.unpack_from(">I",segment,38)[0]!=1000+index*1000:
                        raise RuntimeError("ENA TSO length or sequence mismatch")
                    pseudo=segment[26:34]+bytes([0,6])+struct.pack(">H",size-34)
                    if csum(segment[14:34])!=0xffff or csum(pseudo+segment[34:])!=0xffff:
                        raise RuntimeError("ENA TSO checksum mismatch")
                    payload.extend(segment[54:])
                if payload!=packet[54:]: raise RuntimeError("ENA TSO payload mismatch")
                rxcq=bytearray(64);rxcq[2]=3;rxcq[3]=1;rxcq[5]=4
                struct.pack_into("<H",rxcq,6,2);struct.pack_into("<I",rxcq,12,0x160ff0)
                admin(3,rxcq)
                rxsq=bytearray(64);rxsq[2]=1;rxsq[3]=1;rxsq[4]=0x40;rxsq[6]=rxsq[7]=1
                struct.pack_into("<H",rxsq,8,1);struct.pack_into("<H",rxsq,10,2)
                struct.pack_into("<I",rxsq,12,0x150000)
                admin(4,rxsq)
                rx=bytearray(16);struct.pack_into("<H",rx,0,2048);rx[3]=0x1d
                struct.pack_into("<H",rx,4,23);struct.pack_into("<I",rx,8,0x170000)
                write_mem(0x150000,rx);wr(0x1004,1)
                net.sendall(struct.pack(">I",65536)+bytes(65536))
                net.sendall(struct.pack(">I",len(frame))+frame)
                for _ in range(100):
                    reply=read_mem(0x160ff0,16)
                    if reply[3]&1: break
                    time.sleep(.01)
                else: raise RuntimeError("RX completion timed out")
                if read_mem(0x170000,len(frame))!=frame or struct.unpack_from("<H",reply,6)[0]!=23:
                    raise RuntimeError("RX frame or completion mismatch")
                rx=bytearray(16);struct.pack_into("<H",rx,0,2048);rx[3]=0x1d
                struct.pack_into("<H",rx,4,24);struct.pack_into("<I",rx,8,0x171000)
                write_mem(0x150010,rx);wr(0x1004,2)
                net.sendall(struct.pack(">I",len(sent))+sent)
                for _ in range(100):
                    reply=read_mem(0x161000,16)
                    if reply[3]&1: break
                    time.sleep(.01)
                else: raise RuntimeError("checksum RX completion timed out")
                status=struct.unpack_from("<I",reply)[0]
                if status&0x1ffff != 8|(13<<8)|(1<<16):
                    raise RuntimeError(f"bad RX checksum status: {status:#x}")
                if read_mem(0x171000,len(sent))!=sent: raise RuntimeError("checksum RX frame mismatch")
                # Negotiate the link-change event and make two slots available.
                wr(0x38,0x1a0000);wr(0x3c,0);wr(0x34,(64<<16)|2);wr(0x40,2)
                event=bytearray(64);event[2]=9;event[3]=1;event[17]=26
                struct.pack_into("<I",event,24,1|1<<4)
                admin(5,event)
                notification=read_mem(0x1a0000,64)
                if notification[4]!=1 or struct.unpack_from("<I",notification,16)[0]!=1 or rd(0x44)!=1:
                    raise RuntimeError("link-up event missing: "+notification.hex())
                for _ in range(300):
                    notification=read_mem(0x1a0040,64)
                    if notification[4]&1: break
                    time.sleep(.01)
                else: raise RuntimeError("keep-alive timer did not publish an event")
                if struct.unpack_from("<H",notification)[0]!=4 or struct.unpack_from("<Q",notification,16)[0]!=1:
                    raise RuntimeError("bad keep-alive event: "+notification.hex())
                # Keep a buffer available on RX1, then steer all RSS buckets
                # to a separately created RX2 queue.
                rx[3]=0x1c;write_mem(0x150000,rx);wr(0x1004,3)
                rxcq2=bytearray(64);rxcq2[2]=3;rxcq2[5]=4
                struct.pack_into("<H",rxcq2,6,2);struct.pack_into("<I",rxcq2,12,0x1b0000)
                admin(6,rxcq2)
                rxsq2=bytearray(64);rxsq2[2]=1;rxsq2[4]=0x40;rxsq2[6]=rxsq2[7]=1
                struct.pack_into("<H",rxsq2,8,2);struct.pack_into("<H",rxsq2,10,2)
                struct.pack_into("<I",rxsq2,12,0x1c0000);admin(7,rxsq2)
                getrss=bytearray(64);getrss[2]=8;getrss[17]=12;getrss[18]=1
                rss=admin(8,getrss)
                if struct.unpack_from("<HHH",rss,8)!=(7,7,7): raise RuntimeError("RSS limits mismatch")
                if rss[14]&1 == 0: raise RuntimeError("inline RSS update not advertised")
                write_mem(0x1e0000,struct.pack("<HH",2,0)*128)
                setrss=bytearray(64);setrss[2]=9;setrss[3]=4;setrss[17]=12
                struct.pack_into("<I",setrss,4,512);struct.pack_into("<I",setrss,8,0x1e0000)
                struct.pack_into("<H",setrss,24,7);struct.pack_into("<I",setrss,28,0xffffffff)
                admin(9,setrss)
                rx2=bytearray(16);struct.pack_into("<H",rx2,0,2048);rx2[3]=0x1d
                struct.pack_into("<H",rx2,4,42);struct.pack_into("<I",rx2,8,0x1d0000)
                write_mem(0x1c0000,rx2);wr(0x1008,1)
                net.sendall(struct.pack(">I",len(sent))+sent)
                for _ in range(100):
                    reply=read_mem(0x1b0000,16)
                    if reply[3]&1: break
                    time.sleep(.01)
                else: raise RuntimeError("RSS RX completion timed out")
                if read_mem(0x1d0000,len(sent))!=sent or struct.unpack_from("<I",reply,8)[0]==0:
                    raise RuntimeError("RSS selected packet or hash mismatch")
                getkey=bytearray(64);getkey[2]=8;getkey[3]=4;getkey[17]=10
                struct.pack_into("<I",getkey,4,48);struct.pack_into("<I",getkey,8,0x1f0000)
                keyresp=admin(10,getkey)
                key=read_mem(0x1f0000,48)
                if struct.unpack_from("<II",keyresp,8)!=(2,2) or struct.unpack_from("<I",key)[0]!=10 or not any(key[8:]):
                    raise RuntimeError("RSS key GET mismatch")
                getinput=bytearray(64);getinput[2]=8;getinput[3]=4;getinput[17]=18
                struct.pack_into("<I",getinput,4,256);struct.pack_into("<I",getinput,8,0x1f1000)
                inputresp=admin(11,getinput)
                inputs=bytearray(read_mem(0x1f1000,256))
                if struct.unpack_from("<H",inputresp,8)[0]!=6 or struct.unpack_from("<H",inputs,4)[0]!=0x3c:
                    raise RuntimeError("RSS input GET mismatch")
                struct.pack_into("<H",inputs,68,0) # UDP4 hashes no fields.
                write_mem(0x1f1000,inputs)
                setinput=bytearray(getinput);setinput[2]=9
                struct.pack_into("<H",setinput,22,6)
                admin(12,setinput)
                # RX2 is now empty. A single-bucket update to RX1 must wake a
                # frame queued while its bucket was directed to RX2.
                net.sendall(struct.pack(">I",len(sent))+sent)
                time.sleep(.05)
                inline=bytearray(64);inline[2]=9;inline[17]=12;inline[18]=1
                struct.pack_into("<H",inline,24,7)
                struct.pack_into("<I",inline,28,0)
                struct.pack_into("<H",inline,32,1)
                admin(13,inline)
                for _ in range(100):
                    reply=read_mem(0x160ff0,16)
                    if not reply[3]&1: break
                    time.sleep(.01)
                else: raise RuntimeError("RSS table update did not release queued frame")
                if struct.unpack_from("<I",reply,8)[0]!=0: raise RuntimeError("programmed RSS input not used")
                write_mem(0x1f0000,struct.pack("<II",10,0)+bytes(40))
                setkey=bytearray(getkey);setkey[2]=9
                struct.pack_into("<I",setkey,24,2)
                admin(14,setkey)
                struct.pack_into("<H",inputs,68,0x3c)
                write_mem(0x1f1000,inputs);admin(15,setinput)
                rx[3]=0x1c;write_mem(0x150010,rx);wr(0x1004,4)
                net.sendall(struct.pack(">I",len(sent))+sent)
                for _ in range(100):
                    reply=read_mem(0x161000,16)
                    if not reply[3]&1: break
                    time.sleep(.01)
                else: raise RuntimeError("RSS key RX completion timed out")
                if struct.unpack_from("<I",reply,8)[0]!=0: raise RuntimeError("programmed RSS key not used")
                destroy=bytearray(64);destroy[2]=2;destroy[4]=2;destroy[6]=0x40
                admin(16,destroy)
                destroy=bytearray(64);destroy[2]=4;destroy[4]=2
                admin(17,destroy)
                # Configure jumbo MTU, transmit a large frame, then receive
                # it through two RX completions.
                mtu=bytearray(64);mtu[2]=9;mtu[17]=14
                struct.pack_into("<I",mtu,20,9001);admin(18,mtu)
                jumbo=bytes(i%251 for i in range(9015))
                write_mem(0x220000,jumbo)
                tx=bytearray(16)
                struct.pack_into("<I",tx,0,len(jumbo)|(1<<26)|(1<<27)|(1<<28))
                struct.pack_into("<I",tx,4,22<<22);struct.pack_into("<I",tx,8,0x220000)
                write_mem(0x120010,tx);wr(0x1000,8)
                size=struct.unpack(">I",recv_exact(4))[0]
                if size!=len(jumbo) or recv_exact(size)!=jumbo: raise RuntimeError("ENA jumbo TX mismatch")
                for slot,address,ident in [(0,0x210000,51),(1,0x212000,52)]:
                    desc=bytearray(16);struct.pack_into("<H",desc,0,5000);desc[3]=0x1d
                    struct.pack_into("<H",desc,4,ident);struct.pack_into("<I",desc,8,address)
                    write_mem(0x150000+slot*16,desc)
                wr(0x1004,6);net.sendall(struct.pack(">I",len(jumbo))+jumbo)
                for _ in range(100):
                    first=read_mem(0x160ff0,16);last=read_mem(0x161000,16)
                    if first[3]&1 and last[3]&1: break
                    time.sleep(.01)
                else: raise RuntimeError("ENA jumbo RX completion timed out")
                if struct.unpack_from("<H",first,4)[0]!=5000 or struct.unpack_from("<H",last,4)[0]!=4015 or first[3]&12!=4 or last[3]&12!=8:
                    raise RuntimeError("ENA jumbo RX completion flags mismatch")
                if read_mem(0x210000,5000)+read_mem(0x212000,4015)!=jumbo: raise RuntimeError("ENA jumbo RX mismatch")
                # An unused posted receive buffer must not prevent close.
                rx[3]=0x1c;write_mem(0x150000,rx);wr(0x1004,7)
                destroy=bytearray(64);destroy[2]=2;destroy[3]=1;destroy[4]=1;destroy[6]=0x40
                admin(19,destroy)
                destroy=bytearray(64);destroy[2]=4;destroy[3]=1;destroy[4]=1
                admin(20,destroy)
                write_mem(0x230000,bytes(range(256))*16)
                write_mem(0x232000,bytes(range(256)))
                host=bytearray(64);host[2]=9;host[17]=28
                struct.pack_into("<I",host,20,0x230000)
                struct.pack_into("<I",host,28,0x232000)
                struct.pack_into("<I",host,36,256)
                admin(21,host)
                write_mem(0x230000,b"updated")
                admin(22,host)
                admin(23,bytearray([0,0,9,0]+[0]*13+[28]+[0]*46))
                stats=bytearray(64);stats[2]=11
                reply=admin(24,stats)
                txbytes,txpkts,rxbytes,rxpkts,drops=struct.unpack_from("<5Q",reply,8)
                expected_tx=3*len(frame)+len(udp)+3*54+2500+len(jumbo)
                expected_rx=len(frame)+4*len(sent)+len(jumbo)
                if (txbytes,txpkts,rxbytes,rxpkts,drops)!=(expected_tx,8,expected_rx,6,1):
                    raise RuntimeError("bad ENA basic statistics: "+reply.hex())
                offload=bytearray(64);offload[2]=8;offload[17]=11
                reply=admin(25,offload)
                if struct.unpack_from("<I",reply,8)[0]&0x10 == 0:
                    raise RuntimeError("full IPv6 transport checksum not advertised")
                link=bytearray(64);link[2]=8;link[17]=27
                reply=admin(26,link)
                if struct.unpack_from("<III",reply,8)!=(10000,8,2):
                    raise RuntimeError("bad synthetic link configuration: "+reply.hex())
                hints=bytearray(64);hints[2]=8;hints[17]=3
                reply=admin(27,hints)
                if struct.unpack_from("<8H",reply,8)!=(0,0,0,0,0,0,32,32) or any(reply[24:40]):
                    raise RuntimeError("bad hardware hints: "+reply.hex())
                limits=bytearray(64);limits[2]=8;limits[17]=7;limits[18]=1
                reply=admin(28,limits)
                if (reply[8]!=1 or struct.unpack_from("<9IHH",reply,12)!=
                        (8,8,8,8,4096,4096,4096,4096,255,32,32)):
                    raise RuntimeError("bad extended queue limits: "+reply.hex())
                # Full IPv6 UDP checksum through an eight-byte Hop-by-Hop header.
                ip6=bytearray(14+40+8+8+5+4)
                ip6[:12]=frame[:12];struct.pack_into(">H",ip6,12,0x86dd)
                ip6[14]=0x60;ip6[20]=0;ip6[21]=64
                struct.pack_into(">H",ip6,18,len(ip6)-54)
                ip6[22:38]=bytes.fromhex("20010db8000000000000000000000001")
                ip6[38:54]=bytes.fromhex("20010db8000000000000000000000002")
                ip6[54]=17
                struct.pack_into(">HHHH",ip6,62,1234,5678,13,0);ip6[70:]=b"helloPAD!"
                write_mem(0x140000,ip6)
                meta=bytearray(16)
                struct.pack_into("<I",meta,0,(1<<14)|(1<<20)|(1<<21)|(1<<23)|(1<<24)|(1<<26))
                struct.pack_into("<I",meta,8,48|(14<<8)|(2<<16))
                tx=bytearray(16)
                struct.pack_into("<I",tx,0,len(ip6)|(1<<24)|(1<<27)|(1<<28))
                struct.pack_into("<I",tx,4,(27<<22)|11|(13<<8)|(1<<14))
                struct.pack_into("<I",tx,8,0x140000)
                write_mem(0x120000,meta);write_mem(0x120010,tx);wr(0x1000,10)
                size=struct.unpack(">I",recv_exact(4))[0];packet6=recv_exact(size)
                pseudo=packet6[22:54]+struct.pack(">I3xB",13,17)
                if size!=len(ip6) or packet6[75:]!=b"PAD!" or csum(pseudo+packet6[62:75])!=0xffff:
                    raise RuntimeError("ENA full IPv6 UDP extension checksum mismatch")
                # Full-checksum IPv6 TSO with the same extension header.
                tcp6=bytearray(14+40+8+20+1500)
                tcp6[:62]=ip6[:62];tcp6[54]=6
                struct.pack_into(">H",tcp6,18,len(tcp6)-54)
                struct.pack_into(">I",tcp6,66,100)
                tcp6[74]=0x50;tcp6[75]=0x19
                tcp6[82:]=bytes(i%251 for i in range(1500))
                write_mem(0x140000,tcp6)
                meta=bytearray(16)
                struct.pack_into("<I",meta,0,(1<<14)|(1<<20)|(1<<21)|(1<<23)|(1<<26))
                struct.pack_into("<I",meta,8,48|(14<<8)|(5<<16)|(1000<<22))
                tx=bytearray(16)
                struct.pack_into("<I",tx,0,len(tcp6)|(1<<27)|(1<<28))
                struct.pack_into("<I",tx,4,(28<<22)|11|(12<<8)|(1<<7)|(1<<14))
                struct.pack_into("<I",tx,8,0x140000)
                write_mem(0x120000,meta);write_mem(0x120010,tx);wr(0x1000,12)
                for index,payload_len in enumerate((1000,500)):
                    size=struct.unpack(">I",recv_exact(4))[0];segment=recv_exact(size)
                    pseudo=segment[22:54]+struct.pack(">I3xB",size-62,6)
                    if (size!=82+payload_len or struct.unpack_from(">H",segment,18)[0]!=size-54 or
                            struct.unpack_from(">I",segment,66)[0]!=100+index*1000 or
                            segment[54:62]!=tcp6[54:62] or
                            segment[82:]!=tcp6[82+index*1000:82+index*1000+payload_len] or
                            csum(pseudo+segment[62:])!=0xffff):
                        raise RuntimeError("ENA full IPv6 TSO extension mismatch")
                # Return both consumed slots before reset so a stale timer has
                # space to write if reset fails to revoke the event queue.
                wr(0x40,4)
                if rd(0x44)>=4:
                    raise RuntimeError("no free event slot for reset check")
                events_before_reset=read_mem(0x1a0000,128)
                wr(0x54,1)
                if rd(0x58)&8==0: raise RuntimeError("reset not asserted")
                time.sleep(1.2)
                if read_mem(0x1a0000,128)!=events_before_reset:
                    raise RuntimeError("keep-alive timer wrote to a reset event queue")
                wr(0x60,0x180000)
                wr(0x5c,(0x58<<16)|0x55)
                readless=read_mem(0x180000,8)
                if struct.unpack_from("<H",readless,0)[0]!=0x55 or not (struct.unpack_from("<I",readless,4)[0]&8):
                    raise RuntimeError("readless reset polling failed")
                wr(0x54,0)
                if rd(0x58)&8: raise RuntimeError("reset did not complete")
                # Submit both TX doorbells in one qtest memory operation so the
                # deferred send BH cannot run between the two queue writes.
                # Queue 0 has a backlog; queue 1 must make progress before it
                # drains, without losing or replaying frames.
                wr(0x10,0x100000);wr(0x20,0x110000)
                wr(0x18,(64<<16)|8);wr(0x28,(64<<16)|8)
                for qid in range(2):
                    cq=bytearray(64);cq[2]=3;cq[5]=2
                    struct.pack_into("<H",cq,6,8)
                    struct.pack_into("<I",cq,12,0x130000+qid*0x4000)
                    reply=admin(qid*2,cq)
                    if struct.unpack_from("<H",reply,8)[0]!=qid:
                        raise RuntimeError("unexpected multi-queue CQ ID")
                    sq=bytearray(64);sq[2]=1;sq[4]=0x20;sq[6]=sq[7]=1
                    struct.pack_into("<H",sq,8,qid)
                    struct.pack_into("<H",sq,10,8)
                    struct.pack_into("<I",sq,12,0x120000+qid*0x4000)
                    reply=admin(qid*2+1,sq)
                    if struct.unpack_from("<H",reply,8)[0]!=qid:
                        raise RuntimeError("unexpected multi-queue SQ ID")
                expected=[]
                for qid,count in ((0,6),(1,1)):
                    for i in range(count):
                        packet=frame[:-2]+bytes((qid,i))
                        address=0x240000+qid*0x1000+i*0x100
                        write_mem(address,packet)
                        tx=bytearray(16)
                        struct.pack_into("<I",tx,0,len(packet)|(1<<24)|(1<<26)|(1<<27)|(1<<28))
                        struct.pack_into("<I",tx,4,(qid*16+i)<<22)
                        struct.pack_into("<I",tx,8,address)
                        write_mem(0x120000+qid*0x4000+i*16,tx)
                        expected.append((qid,i))
                write_mem(bar+0x1000,struct.pack("<II",6,1))
                got=[]
                for _ in expected:
                    size=struct.unpack(">I",recv_exact(4))[0]
                    packet=recv_exact(size)
                    if size!=len(frame) or packet[:-2]!=frame[:-2]:
                        raise RuntimeError("multi-queue TX frame corrupt")
                    got.append(tuple(packet[-2:]))
                if sorted(got)!=sorted(expected) or got.index((1,0))>=got.index((0,5)):
                    raise RuntimeError("multi-queue TX starvation or replay: "+str(got))
                for qid,count in ((0,6),(1,1)):
                    for i in range(count):
                        cqe=read_mem(0x130000+qid*0x4000+i*8,8)
                        if struct.unpack("<HBBHH",cqe)!=(qid*16+i,0,1,qid,i+1):
                            raise RuntimeError("bad multi-queue TX completion: "+cqe.hex())
                print("ENA multi-queue deferred TX:",got)
                print("ENA PCI discovery, admin DMA, MSI-X, checksum, IPv6 extension TSO, jumbo TX/RX, link event, teardown and reset passed")
        finally:
            proc.terminate()
            try: proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill();proc.wait()
            errfile.close()

if __name__=="__main__":
    main()
