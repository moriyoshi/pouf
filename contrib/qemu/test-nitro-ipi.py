#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Run two-vCPU BIOS probes for INIT/SIPI and fixed interrupt delivery."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def tool(cross, native):
    found = shutil.which(cross) or shutil.which(native)
    if not found:
        raise RuntimeError(f"need {cross} (install x86 GNU binutils)")
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("qemu", help="x86_64 QEMU system executable")
    parser.add_argument("--expect-disabled-start", type=int, choices=(0, 1),
                        help="require this AP marker value with the BSP APIC disabled")
    parser.add_argument("--expect-disabled-icr", type=lambda value: int(value, 0),
                        help="require this ICR readback after the disabled-BSP start sequence")
    parser.add_argument("--expect-disabled-fixed", type=int, choices=(0, 1),
                        help="require this fixed interrupt count while the BSP APIC is disabled")
    parser.add_argument("--expect-reenabled-fixed", type=int, choices=(0, 1),
                        help="require this fixed interrupt count after re-enabling the BSP APIC")
    args = parser.parse_args()
    qemu = shutil.which(args.qemu) if not os.path.dirname(args.qemu) else os.path.abspath(args.qemu)
    if not qemu:
        raise RuntimeError("QEMU executable not found")
    source = Path(__file__).with_name("nitro-ipi-probe.S").resolve()
    with tempfile.TemporaryDirectory(prefix="pouf-ipi-") as directory:
        root = Path(directory)
        obj, elf, disk = root / "probe.o", root / "probe.elf", root / "probe.img"
        subprocess.run([tool("x86_64-linux-gnu-as", "as"), "--32", "-o", obj, source], check=True)
        subprocess.run([tool("x86_64-linux-gnu-ld", "ld"), "-m", "elf_i386", "-Ttext", "0x7c00", "-o", elf, obj], check=True)
        subprocess.run([tool("x86_64-linux-gnu-objcopy", "objcopy"), "-O", "binary", elf, disk], check=True)
        data = disk.read_bytes()
        if len(data) != 4096 or data[510:512] != b"\x55\xaa":
            raise RuntimeError("invalid boot image")
        with disk.open("ab") as image:
            image.truncate(1024 * 1024)
        run = subprocess.run([qemu, "-machine", "q35,accel=tcg", "-cpu", "max", "-smp", "2",
                              "-m", "128", "-nodefaults", "-display", "none", "-monitor", "none",
                              "-serial", "none", "-debugcon", "stdio", "-no-reboot",
                              "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                              "-drive", f"file={disk},format=raw,if=ide"],
                             capture_output=True, text=True, timeout=60)
        if run.returncode != 33:
            raise RuntimeError(f"guest probe failed ({run.returncode}): {run.stdout} {run.stderr}")
        values = {}
        for line in run.stdout.splitlines():
            key, value = line.split("=", 1)
            values[key] = int(value, 16)
        expected = {"disabled_ap_started", "disabled_icr", "disabled_esr", "enabled_ap_started", "enabled_icr", "enabled_esr",
                    "enabled_fixed_received", "enabled_sender_icr", "enabled_sender_esr",
                    "disabled_fixed_received", "disabled_sender_icr", "disabled_sender_esr", "reenabled_fixed_received"}
        if set(values) != expected or values["disabled_ap_started"] not in (0, 1):
            raise RuntimeError(f"unexpected probe output: {run.stdout!r}")
        if values["enabled_ap_started"] != 1:
            raise RuntimeError(f"enabled BSP failed to start AP: {values}")
        if (values["enabled_fixed_received"] != 1 or values["disabled_fixed_received"] not in (0, 1)
                or values["reenabled_fixed_received"] not in (0, 1)):
            raise RuntimeError(f"fixed interrupt control failed: {values}")
        if args.expect_disabled_start is not None and values["disabled_ap_started"] != args.expect_disabled_start:
            raise RuntimeError(f"disabled BSP AP marker {values['disabled_ap_started']}, expected {args.expect_disabled_start}")
        if args.expect_disabled_icr is not None and values["disabled_icr"] != args.expect_disabled_icr:
            raise RuntimeError(f"disabled BSP ICR {values['disabled_icr']:#x}, expected {args.expect_disabled_icr:#x}")
        for key, expected_value in (("disabled_fixed_received", args.expect_disabled_fixed),
                                    ("reenabled_fixed_received", args.expect_reenabled_fixed)):
            if expected_value is not None and values[key] != expected_value:
                raise RuntimeError(f"{key} {values[key]}, expected {expected_value}")
        print(json.dumps({key: f"0x{value:08x}" for key, value in values.items()}, indent=2))


if __name__ == "__main__":
    main()
