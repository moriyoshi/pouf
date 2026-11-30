#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compile the shims against a configured QEMU 8.2.2 build's real C headers.

This is an API/object check, not a linked KVM build or native guest test.
"""
import argparse
import json
from pathlib import Path
import shlex
import shutil
import subprocess


def compile_flags(entry):
    original = entry.get("arguments") or shlex.split(entry["command"])
    flags = []
    skip = False
    for token in original:
        if skip:
            skip = False
            continue
        if token in ("-o", "-c", "-MF", "-MQ", "-MT"):
            skip = True
            continue
        if token in ("-MD", "-MMD", "-MP"):
            continue
        # Meson's compdb can preserve Ninja's quote escaping inside a -D.
        if token.startswith("-DCONFIG_"):
            token = token.replace('\\\"', '"')
        flags.append(token)
    return flags


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("archive_directory", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--device", choices=("heartbeat", "storvsp", "all"), default="all")
    parser.add_argument("--source-directory", type=Path, default=Path(__file__).resolve().parent)
    args = parser.parse_args()
    build = args.build.resolve()
    archive = args.archive_directory.resolve()
    commands = json.loads((build / "compile_commands.json").read_text())
    entry = next((c for c in commands
                  if "qemu-x86_64-softmmu" in " ".join(
                      c.get("arguments") or shlex.split(c.get("command", "")))
                  and c["file"].endswith(("/hw/hyperv/vmbus.c",
                                         "/hw/hyperv/hv-balloon-stub.c"))), None)
    if entry is None:
        parser.error("need a configured x86_64-softmmu QEMU build")
    ninja = shutil.which("ninja")
    if not ninja:
        parser.error("ninja is required to generate QEMU headers")
    subprocess.run([ninja, "qemu-version.h", "config-poison.h",
                    "qapi/qapi-types-machine.h", "qapi/qapi-types-migration.h"],
                   cwd=build, check=True)
    flags = compile_flags(entry)
    devices = ("heartbeat", "storvsp") if args.device == "all" else (args.device,)
    for device in devices:
        source = args.source_directory.resolve() / ("pouf-" + device + ".c")
        output = args.output.resolve()
        if args.device == "all" and device != "heartbeat":
            output = output.with_name(output.stem + "-storvsp" + output.suffix)
        command = flags + ["-Werror", "-I" + str(archive),
                           "-o", str(output), "-c", str(source)]
        subprocess.run(command, cwd=entry["directory"], check=True)
        print(f"Compiled Pouf {device} shim against the configured QEMU C API")


if __name__ == "__main__":
    main()
