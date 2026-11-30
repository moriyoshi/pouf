#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Stage the optional Pouf VMBus devices into an explicit QEMU 8.2.2 tree."""
import argparse
import hashlib
from pathlib import Path
import shutil

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("qemu_source", type=Path)
parser.add_argument("archive_directory", type=Path)
parser.add_argument("--abi-header", type=Path)
parser.add_argument("--heartbeat-source", type=Path)
parser.add_argument("--storage-source", type=Path)
args = parser.parse_args()
source = args.qemu_source.resolve()
archive = args.archive_directory.resolve()
here = Path(__file__).resolve().parent
repo = here.parent.parent
if (source / "VERSION").read_text().strip() != "8.2.2":
    parser.error("only QEMU 8.2.2 is supported")
pins = {
    "include/hw/hyperv/vmbus.h": "41a6febaa706b93a5076635cdad9ad2ce206c4e10cbfe2fc7cc22557af7bae82",
    "hw/hyperv/vmbus.c": "2444d3331f1f47b75864a5d41853c7303f4613fdb99b0da14417c0526207cba1",
}
for name, expected in pins.items():
    if hashlib.sha256((source / name).read_bytes()).hexdigest() != expected:
        parser.error(f"{name} differs from pinned QEMU 8.2.2")
for name in ("libpouf_vmbus.a", "libpouf_vmbus.h"):
    if not (archive / name).is_file():
        parser.error(f"missing {archive / name}; build the Go c-archive first")

option = """
# Pouf heartbeat integration (optional, explicitly linked Go archive).
option('pouf_vmbus_lib', type: 'string', value: '',
       description: 'Absolute path to libpouf_vmbus.a for the VMBus heartbeat device')
"""
meson = """
# Pouf heartbeat integration.
pouf_lib = get_option('pouf_vmbus_lib')
if pouf_lib != ''
  if not fs.is_file(pouf_lib)
    error('pouf_vmbus_lib must name an existing Go c-archive')
  endif
  pouf_dep = declare_dependency(
    compile_args: ['-I' + fs.parent(pouf_lib)],
    link_args: [pouf_lib, '-lpthread', '-ldl', '-lm'])
  specific_ss.add(when: 'CONFIG_VMBUS',
                  if_true: [files('pouf-heartbeat.c'), pouf_dep])
endif
"""
storage_meson = """
# Pouf StorVSP integration.
if pouf_lib != ''
  specific_ss.add(when: 'CONFIG_VMBUS',
                  if_true: [files('pouf-storvsp.c'), pouf_dep])
endif
"""
blocks = (("meson_options.txt", option, "Pouf heartbeat integration"),
          ("hw/hyperv/meson.build", meson, "Pouf heartbeat integration"),
          ("hw/hyperv/meson.build", storage_meson, "Pouf StorVSP integration"))
# Validate every destination before writing anything.
copies = {
    source / "hw/hyperv/pouf-heartbeat.c": (args.heartbeat_source or here / "pouf-heartbeat.c"),
    source / "hw/hyperv/pouf-storvsp.c": (args.storage_source or here / "pouf-storvsp.c"),
    archive / "pouf_vmbus.h": (args.abi_header or repo / "cmd/pouf-vmbus-qemu/pouf_vmbus.h"),
}
for dest, original in copies.items():
    if dest.exists() and dest.read_bytes() != original.read_bytes():
        parser.error(f"refusing to overwrite a different file: {dest}")
for name, block, marker in blocks:
    content = (source / name).read_text()
    if marker in content and block.strip() not in content:
        parser.error(f"{name} has a different Pouf integration block")
for dest, original in copies.items():
    shutil.copyfile(original, dest)
for name, block, marker in blocks:
    dest = source / name
    content = dest.read_text()
    if block.strip() not in content:
        dest.write_text(content + block)
print(f"Staged Pouf heartbeat and StorVSP into {source}")
print(f"Configure QEMU with -Dpouf_vmbus_lib={archive / 'libpouf_vmbus.a'}")
