#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise the experimental EBS Identify Controller data with QEMU qtest."""
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

def main():
    qemu = str(Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory(prefix="pouf-ebs-") as tmp:
        root = Path(tmp)
        disk = root / "disk.raw"
        with disk.open("wb") as f:
            f.truncate(8 * 1024 * 1024)
        sockpath = root / "qtest"
        cmd = [qemu, "-machine", "q35,accel=tcg", "-m", "128",
               "-nodefaults", "-display", "none", "-S",
               "-qtest", "unix:" + str(sockpath) + ",server=on,wait=off",
               "-drive", "if=none,id=disk,format=raw,file=" + str(disk),
               "-device", "nvme,drive=disk,serial=vol00000000000000000,x-pouf-ebs=on"]
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            for _ in range(100):
                if sockpath.exists():
                    break
                if proc.poll() is not None:
                    raise RuntimeError(proc.stderr.read().decode())
                time.sleep(.05)
            with socket.socket(socket.AF_UNIX) as sock:
                sock.settimeout(5)
                sock.connect(str(sockpath))
                f = sock.makefile("rwb", buffering=0)
                def call(command):
                    f.write((command + "\n").encode())
                    while True:
                        line = f.readline().decode().strip()
                        if not line:
                            raise RuntimeError("qtest disconnected")
                        if line.startswith("OK"):
                            return line
                        if line.startswith("FAIL"):
                            raise RuntimeError(line)
                def out(port, value):
                    call(f"outl {port:#x} {value:#x}")
                def pci(dev, reg):
                    out(0xcf8, 0x80000000 | dev << 11 | reg)
                    return int(call("inl 0xcfc").split()[1], 0)
                dev = next(i for i in range(32) if pci(i, 0) == 0x80611d0f)
                def pciwrite(reg, value):
                    out(0xcf8, 0x80000000 | dev << 11 | reg)
                    out(0xcfc, value)
                bar = 0xfeb00000
                pciwrite(0x10, bar)
                pciwrite(0x14, 0)
                pciwrite(4, pci(dev, 4) | 6)
                def wr(addr, value):
                    call(f"writel {addr:#x} {value:#x}")
                def rd(addr):
                    return int(call(f"readl {addr:#x}").split()[1], 0)
                wr(bar + 0x24, 0x000f000f)
                wr(bar + 0x28, 0x100000)
                wr(bar + 0x2c, 0)
                wr(bar + 0x30, 0x110000)
                wr(bar + 0x34, 0)
                wr(bar + 0x14, 0x00460001)
                for _ in range(100):
                    if rd(bar + 0x1c) & 1:
                        break
                    time.sleep(.01)
                else:
                    raise RuntimeError("NVMe controller did not become ready")
                request = bytearray(64)
                struct.pack_into("<I", request, 0, 0x00010006)
                struct.pack_into("<Q", request, 24, 0x120000)
                struct.pack_into("<I", request, 40, 1)
                call("write 0x100000 64 0x" + request.hex())
                wr(bar + 0x1000, 1)
                for _ in range(100):
                    completion = bytes.fromhex(call("read 0x110000 16").split()[1][2:])
                    if struct.unpack_from("<H", completion, 14)[0] & 1:
                        break
                    time.sleep(.01)
                else:
                    raise RuntimeError("NVMe identify did not complete")
                status = struct.unpack_from("<H", completion, 14)[0] >> 1
                if status:
                    raise RuntimeError(f"NVMe identify failed: {status:#x}")
                data = bytes.fromhex(call("read 0x120000 4096").split()[1][2:])
                assert struct.unpack_from("<HH", data) == (0x1d0f, 0x1d0f)
                assert data[4:24].rstrip() == b"vol00000000000000000"
                assert data[24:64].rstrip() == b"Amazon Elastic Block Store"
                assert data[3072:3104] == b"sda1" + b" " * 28
                print("EBS PCI identity and Identify Controller data passed")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

if __name__ == "__main__":
    main()
