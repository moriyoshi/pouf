#!/usr/bin/env python3
"""Build a disposable EFI-only disk for the ARM64 StorVSP diagnostic.

This fixture expects a GPT Linux image with its root filesystem in partition 1,
one EFI partition, and Debian/Ubuntu-style /boot files. The caller separately creates
a disposable raw copy of the image for the synthetic disk. This tool never
modifies the input image and refuses to overwrite the output.
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


def run(*args, capture=False):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE if capture else None,
                          stderr=subprocess.PIPE if capture else None, text=True).stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--kernel-version", required=True)
    parser.add_argument("--efi-vendor", default="debian")
    parser.add_argument("--kernel-args", default="", help="additional simple kernel command-line arguments")
    parser.add_argument("--mtools-dir", default="", help="directory containing mcopy and mmd")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9._+-]+", args.kernel_version):
        parser.error("kernel version contains unsupported characters")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", args.efi_vendor):
        parser.error("EFI vendor contains unsupported characters")
    if args.kernel_args and not all(re.fullmatch(r"[A-Za-z0-9._=,+:/-]+", value) for value in args.kernel_args.split()):
        parser.error("kernel arguments contain unsupported characters")
    kernel_args = " ".join(args.kernel_args.split())
    output = Path(args.output).absolute()
    if "@@" in str(output):
        parser.error("output path cannot contain @@")
    mcopy = str(Path(args.mtools_dir) / "mcopy") if args.mtools_dir else "mcopy"
    mmd = str(Path(args.mtools_dir) / "mmd") if args.mtools_dir else "mmd"
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    completed = False
    try:
        with tempfile.TemporaryDirectory(prefix="pouf-efi-only-") as tmp:
            work = Path(tmp)
            raw, root = work / "source.raw", work / "root.raw"
            run("qemu-img", "convert", "-O", "raw", "--", str(Path(args.image).absolute()), str(raw))
            table = json.loads(run("sfdisk", "--json", str(raw), capture=True))["partitiontable"]
            if table["label"] != "gpt" or table.get("sectorsize", 512) != 512:
                raise ValueError("fixture requires a 512-byte-sector GPT image")
            partitions = table["partitions"]
            roots = [p for p in partitions if p["node"] == str(raw) + "1"]
            esps = [p for p in partitions if p["type"].lower() == "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"]
            if len(roots) != 1 or len(esps) != 1 or roots[0] is esps[0]:
                raise ValueError("fixture requires partition 1 and exactly one separate EFI partition")
            root_part, esp = roots[0], esps[0]
            root_uuid = root_part["uuid"].lower()
            if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", root_uuid):
                raise ValueError("invalid root partition UUID")
            root_offset, root_size = root_part["start"] * 512, root_part["size"] * 512
            esp_offset, esp_size = esp["start"] * 512, esp["size"] * 512
            if (min(root_offset, root_size, esp_offset, esp_size) <= 0 or
                    root_offset + root_size > raw.stat().st_size or esp_offset + esp_size > raw.stat().st_size):
                raise ValueError("invalid disk partition bounds")
            run("dd", f"if={raw}", f"of={root}", "bs=4M", f"skip={root_offset}", f"count={root_size}",
                "iflag=skip_bytes,count_bytes", "conv=sparse", "status=none")
            kernel, initrd = work / "vmlinuz", work / "initrd"
            for src, dst in [(f"/boot/vmlinuz-{args.kernel_version}", kernel),
                             (f"/boot/initrd.img-{args.kernel_version}", initrd)]:
                run("debugfs", "-R", f"dump {src} {dst}", str(root), capture=True)
                if not dst.is_file() or dst.stat().st_size == 0:
                    raise ValueError(f"guest file missing: {src}")
            run("debugfs", "-R", f"rdump /boot/grub/arm64-efi {work}", str(root), capture=True)
            modules = work / "arm64-efi"
            if not (modules / "linux.mod").is_file():
                raise ValueError("guest ARM64 boot modules are missing")
            with output.open("r+b") as disk:
                disk.truncate((esp["start"] + esp["size"] + 2048) * 512)
            run("sgdisk", "--clear", f"--new=15:{esp['start']}:{esp['start'] + esp['size'] - 1}",
                "--typecode=15:ef00", str(output), capture=True)
            run("dd", f"if={raw}", f"of={output}", "bs=4M", f"skip={esp_offset}", f"seek={esp_offset}",
                f"count={esp_size}", "iflag=skip_bytes,count_bytes", "oflag=seek_bytes", "conv=notrunc,sparse", "status=none")
            cfg = work / "grub.cfg"
            cfg.write_text("search --no-floppy --file --set=root /vmlinuz\n"
                           "set prefix=($root)/boot/grub\ninsmod linux\n"
                           f"linux /vmlinuz root=PARTUUID={root_uuid} ro {kernel_args}\ninitrd /initrd\nboot\n")
            drive = f"{output}@@{esp_offset}"
            run(mmd, "-i", drive, "::/boot", "::/boot/grub")
            run(mcopy, "-s", "-i", drive, str(modules), "::/boot/grub/")
            run(mcopy, "-i", drive, str(kernel), str(initrd), "::/")
            run(mcopy, "-o", "-i", drive, str(cfg), f"::/EFI/{args.efi_vendor}/grub.cfg")
            run(mcopy, "-o", "-i", drive, f"::/EFI/{args.efi_vendor}/grubaa64.efi", "::/EFI/BOOT/grubaa64.efi")
        completed = True
    finally:
        if not completed:
            output.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
