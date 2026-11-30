#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Measure BIOS boot-sector BSP LAPIC state with real guest instructions."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def tool(cross, native):
    return shutil.which(cross) or shutil.which(native) or (_ for _ in ()).throw(
        RuntimeError(f"missing {cross} or {native}"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("qemu", help="x86_64 QEMU system executable")
    parser.add_argument("--expect-svr", type=lambda value: int(value, 0),
                        help="require this firmware handoff SVR value")
    args = parser.parse_args()
    qemu = shutil.which(args.qemu) if not os.path.dirname(args.qemu) else os.path.abspath(args.qemu)
    if not qemu:
        parser.error("QEMU executable not found")
    source = Path(__file__).with_name("nitro-lapic-probe.S").resolve()
    with tempfile.TemporaryDirectory(prefix="pouf-lapic-") as directory:
        root = Path(directory)
        obj, elf, disk = root / "probe.o", root / "probe.elf", root / "probe.img"
        subprocess.run([tool("x86_64-linux-gnu-as", "as"), "--32", "-o", obj, source], check=True)
        subprocess.run([tool("x86_64-linux-gnu-ld", "ld"), "-m", "elf_i386", "-Ttext", "0x7c00", "-o", elf, obj], check=True)
        subprocess.run([tool("x86_64-linux-gnu-objcopy", "objcopy"), "-O", "binary", elf, disk], check=True)
        if disk.stat().st_size != 512 or disk.read_bytes()[-2:] != b"\x55\xaa":
            raise RuntimeError("invalid boot sector")
        with disk.open("ab") as image:
            image.truncate(1024 * 1024)
        run = subprocess.run([qemu, "-machine", "q35,accel=tcg", "-cpu", "max", "-smp", "2",
                              "-m", "128", "-nodefaults", "-display", "none", "-monitor", "none",
                              "-serial", "none", "-debugcon", "stdio", "-no-reboot",
                              "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                              "-drive", f"file={disk},format=raw,if=ide"],
                             capture_output=True, text=True, timeout=30)
        if run.returncode != 33:
            raise RuntimeError(f"guest probe failed ({run.returncode}): {run.stdout} {run.stderr}")
        values = {}
        for line in run.stdout.splitlines():
            key, value = line.split("=", 1)
            values[key] = int(value, 16)
        if set(values) != {"svr", "svr_disabled", "svr_enabled",
                           "lint_after_disable", "lint_disabled", "lint_enabled"}:
            raise RuntimeError(f"unexpected probe output: {run.stdout!r}")
        if (values["svr_disabled"] != (values["svr"] & ~0x100) or
                values["svr_enabled"] != (values["svr"] | 0x100) or
                values["lint_enabled"] & 0x10700 != 0x400):
            raise RuntimeError(f"APIC probe control checks failed: {values}")
        if args.expect_svr is not None and values["svr"] != args.expect_svr:
            raise RuntimeError(f"handoff SVR {values['svr']:#x}, expected {args.expect_svr:#x}")
        print(json.dumps({key: f"0x{value:08x}" for key, value in values.items()}, indent=2))


if __name__ == "__main__":
    main()
