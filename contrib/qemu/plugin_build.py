#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Build an isolated stock QEMU with the public TCG plugin interface."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile


SHA256 = "5a8289c7940dc77d3873c81a6c29ba3afe1446fc9d36e77fa1658cdbecb84b22"


def tool(value):
    found = shutil.which(value)
    result = Path(found or value).absolute()
    if not result.is_file():
        raise RuntimeError(f"missing build tool: {value}")
    return str(result)


def extract_filter(member, destination):
    # This macOS-only EDK2 link points outside the archive and is not needed
    # by the build. All other entries must pass Python's safe data filter.
    if (member.name == "qemu-11.1.3/roms/edk2/EmulatorPkg/Unix/Host/X11IncludeHack"
            and member.issym() and member.linkname == "/opt/X11/include"):
        return None
    return tarfile.data_filter(member, destination)


def run(args, **kwargs):
    print("+ " + " ".join(map(str, args)), flush=True)
    return subprocess.run([str(arg) for arg in args], check=True, **kwargs)


def has_vfio_user_pci(device_list):
    """Check QEMU's advertised device list, without inferring guest support."""
    return re.search(r'^name "vfio-user-pci"(?:,|$)', device_list, re.MULTILINE) is not None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cc", required=True)
    parser.add_argument("--cxx", required=True)
    parser.add_argument("--ar", required=True)
    parser.add_argument("--target", choices=("x86_64", "aarch64"), default="x86_64")
    parser.add_argument("--jobs", type=int, default=8)
    args = parser.parse_args()
    if not 1 <= args.jobs <= 128:
        parser.error("--jobs must be in 1..128")
    with args.source.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != SHA256:
            parser.error("QEMU source SHA-256 mismatch")
    cc, cxx, ar, ninja = map(tool, (args.cc, args.cxx, args.ar, "ninja"))
    output = args.output.absolute()
    with tempfile.TemporaryDirectory(prefix="pouf-plugin-qemu-") as temporary:
        root = Path(temporary)
        with tarfile.open(args.source) as archive:
            archive.extractall(root, filter=extract_filter)
        source = root / "qemu-11.1.3"
        build = root / "build"
        build.mkdir()
        # All Python/build dependencies must already be installed on the host;
        # a Bazel action must not fetch packages behind the dependency graph.
        environment = dict(os.environ, AR=ar, PIP_NO_INDEX="1")
        options = ["--target-list=" + args.target + "-softmmu", "--enable-plugins",
                   "--disable-kvm", "--disable-werror", "--disable-docs",
                   "--disable-tools", "--disable-download", "--cc=" + cc,
                   "--cxx=" + cxx]
        for variable, option in (("QEMU_EXTRA_CFLAGS", "--extra-cflags="),
                                 ("QEMU_EXTRA_LDFLAGS", "--extra-ldflags=")):
            if os.environ.get(variable):
                options.append(option + os.environ[variable])
        run([source / "configure", *options], cwd=build, env=environment)
        binary_name = "qemu-system-" + args.target
        run([ninja, "-j", args.jobs, binary_name], cwd=build, env=environment)
        (output / "bin").mkdir(parents=True)
        binary = output / "bin" / binary_name
        shutil.copy2(build / binary_name, binary)
        shutil.copytree(source / "pc-bios", output / "share/qemu")
        for name in ("COPYING", "COPYING.LIB", "LICENSE"):
            if (source / name).is_file():
                shutil.copyfile(source / name, output / name)
        version = subprocess.check_output([binary, "--version"], text=True)
        if not version.startswith("QEMU emulator version 11.1.3"):
            raise RuntimeError("unexpected QEMU version")
        symbols = subprocess.check_output(["nm", "-D", binary], text=True)
        for symbol in ("qemu_plugin_set_pc", "qemu_plugin_read_register",
                       "qemu_plugin_write_register", "qemu_plugin_read_memory_hwaddr",
                       "qemu_plugin_write_memory_hwaddr"):
            if not any(line.split()[-1:] == [symbol] for line in symbols.splitlines()):
                raise RuntimeError(f"plugin API is missing {symbol}")
        device_list = subprocess.check_output([binary, "-device", "help"], text=True)
        (output / "build-manifest.json").write_text(json.dumps({
            "qemu_version": "11.1.3", "source_sha256": SHA256,
            "plugins": True, "provider_devices": False, "guest_arch": args.target,
            "vfio_user_pci": has_vfio_user_pci(device_list),
            "guest_acceptance": "not_run",
        }, indent=2) + "\n")


if __name__ == "__main__":
    main()
