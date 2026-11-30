#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Build the experimental x86-64 Nitro UEFI chainloader with GNU binutils."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile


def find_tool(cross, native):
    found = shutil.which(cross) or shutil.which(native)
    if not found:
        raise RuntimeError(f"missing {cross} or {native}")
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="output unsigned PE/COFF EFI application")
    parser.add_argument("--trace", action="store_true", help="emit a handoff marker to QEMU debug port 0xe9")
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    assembler = find_tool("x86_64-linux-gnu-as", "as")
    linker = find_tool("x86_64-linux-gnu-ld", "ld")
    objcopy = find_tool("x86_64-linux-gnu-objcopy", "objcopy")
    with tempfile.TemporaryDirectory(prefix="pouf-nitro-efi-build-") as tmp:
        root = Path(tmp)
        objects = []
        for name in ("nitro-uefi-chain", "nitro-uefi-handoff"):
            obj = root / f"{name}.o"
            flags = ["--defsym", "pouf_chain_trace=1"] if args.trace else []
            subprocess.run([assembler, "--64", *flags, "-o", obj, here / f"{name}.S"], check=True)
            objects.append(obj)
        flat = root / "chain.bin"
        subprocess.run([linker, "-m", "elf_x86_64", "-Ttext", "0", "--oformat", "binary",
                        "-e", "efi_main", "-o", flat, *objects], check=True)
        escaped = str(flat).replace("\\", "\\\\").replace('"', '\\"')
        wrapper = root / "wrapper.S"
        wrapper.write_text(f'.section .pouf,"awx"\n.global efi_main\nefi_main:\n.incbin "{escaped}"\n'
                           '.section .data,"aw"\n.quad efi_main\n', encoding="ascii")
        obj, coff = root / "wrapper.o", root / "wrapper-coff.o"
        subprocess.run([assembler, "--64", "-o", obj, wrapper], check=True)
        subprocess.run([objcopy, "-O", "pe-x86-64", obj, coff], check=True)
        subprocess.run([linker, "-mi386pep", "--subsystem", "10", "-e", "efi_main",
                        "-o", args.output.resolve(), coff], check=True)


if __name__ == "__main__":
    main()
