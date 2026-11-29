#!/usr/bin/env python3
"""Build the disposable x86-64 UEFI boot-entry test application."""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def tool(cross, native):
    found = shutil.which(cross) or shutil.which(native)
    if not found:
        raise RuntimeError(f"missing {cross} or {native}")
    return found


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: build_nitro_boot_entry.py OUTPUT")
    source = Path(__file__).with_name("nitro_boot_entry_fixture.S")
    with tempfile.TemporaryDirectory(prefix="pouf-entry-build-") as tmp:
        root = Path(tmp)
        assembler = tool("x86_64-linux-gnu-as", "as")
        linker = tool("x86_64-linux-gnu-ld", "ld")
        objcopy = tool("x86_64-linux-gnu-objcopy", "objcopy")
        subprocess.run([assembler, "--64", "-o", root / "entry.o", source], check=True)
        subprocess.run([linker, "-m", "elf_x86_64", "-Ttext", "0", "--oformat", "binary",
                        "-e", "efi_main", "-o", root / "entry.bin", root / "entry.o"], check=True)
        binary = str(root / "entry.bin").replace("\\", "\\\\").replace('"', '\\"')
        (root / "wrapper.S").write_text(
            f'.section .pouf,"awx"\n.global efi_main\nefi_main:\n.incbin "{binary}"\n'
            '.section .data,"aw"\n.quad efi_main\n', encoding="ascii")
        subprocess.run([assembler, "--64", "-o", root / "wrapper.o", root / "wrapper.S"], check=True)
        subprocess.run([objcopy, "-O", "pe-x86-64", root / "wrapper.o", root / "wrapper-coff.o"], check=True)
        subprocess.run([linker, "-mi386pep", "--subsystem", "10", "-e", "efi_main",
                        "-o", Path(sys.argv[1]).resolve(), root / "wrapper-coff.o"], check=True)


if __name__ == "__main__":
    main()
