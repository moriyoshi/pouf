#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Package the experimental Azure x64 TCG runner's built artifacts."""
import hashlib
import json
import shutil
import sys
from pathlib import Path


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    if len(sys.argv) != 6:
        raise SystemExit("usage: package_x64_bundle.py QEMU_DIR PLUGIN FIRMWARE NOTICE OUTPUT")
    qemu, plugin, firmware, notice, output = map(Path, sys.argv[1:])
    metadata = json.loads((qemu / "build-manifest.json").read_text(encoding="utf-8"))
    if metadata.get("guest_arch") != "x86_64" or metadata.get("qemu_version") != "11.1.3" or metadata.get("plugins") is not True:
        raise ValueError("QEMU bundle is not the pinned x86-64 plugin build")
    binary = qemu / "bin/qemu-system-x86_64"
    if not binary.is_file() or not (qemu / "share/qemu").is_dir():
        raise ValueError("QEMU bundle is missing its executable or firmware data")
    if not all(p.is_file() and p.stat().st_size for p in (plugin, firmware, notice)):
        raise ValueError("plugin, firmware, or firmware notice is missing")
    output.mkdir(exist_ok=True)
    if any(output.iterdir()):
        raise ValueError("bundle output directory is not empty")
    shutil.copytree(qemu, output / "qemu", symlinks=True)
    shutil.copy2(plugin, output / "vmbus_tcg_probe.so")
    shutil.copy2(firmware, output / "MSVM.fd")
    shutil.copy2(notice, output / "MSVM-LICENSE")
    manifest = {
        "schema_version": 1,
        "kind": "azure-x64-tcg",
        "qemu_version": "11.1.3",
        "qemu_sha256": digest(output / "qemu/bin/qemu-system-x86_64"),
        "plugin_sha256": digest(output / "vmbus_tcg_probe.so"),
        "firmware_sha256": digest(output / "MSVM.fd"),
    }
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
