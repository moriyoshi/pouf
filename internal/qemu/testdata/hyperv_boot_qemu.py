#!/usr/bin/env python3
"""Test-only enablement of the single-VP Hyper-V TCG CPU implementation."""
import os
import sys

args = sys.argv[1:]
if '-cpu' in args:
    index = args.index('-cpu') + 1
    if args[index] != 'max':
        raise SystemExit('expected x86 TCG max CPU')
    if not os.environ.get('POUF_BOOT_HYPERV_PLUGIN'):
        args[index] += ',x-pouf-hyperv-tcg=on'
    elif os.environ.get('POUF_BOOT_HYPERV_FORCE_XAPIC') == '1':
        args[index] += ',x2apic=off'
if '-machine' in args and os.environ.get('POUF_BOOT_HYPERV_TEST_ACPI'):
    args += ['-acpitable', 'sig=SSDT,data=' + os.environ['POUF_BOOT_HYPERV_TEST_ACPI']]
if '-machine' in args and os.environ.get('POUF_BOOT_HYPERV_PLUGIN'):
    plugin = os.environ['POUF_BOOT_HYPERV_PLUGIN'] + ',page=on,guest=on'
    if os.environ.get('POUF_BOOT_HYPERV_NET') == '1':
        # The test network listener accepts one connection: NetVSP owns it.
        index = args.index('-netdev')
        if args[index + 1] != 'stream,id=pouf-net,server=off,addr.type=unix,addr.path=network.sock':
            raise SystemExit('unexpected test network backend')
        del args[index:index + 2]
        index = next(i for i in range(len(args) - 1) if args[i] == '-device' and args[i + 1].startswith('virtio-net-pci,netdev=pouf-net,'))
        del args[index:index + 2]
        args += ['-nic', 'none']
        plugin += ',net=on'
    if os.environ.get('POUF_BOOT_HYPERV_DISK'):
        plugin += ',disk=on'
    if os.environ.get('POUF_BOOT_HYPERV_IDLE_PUMP') == '1':
        plugin += ',idle-pump=on,idle-arp-probe=on'
    if os.environ.get('POUF_BOOT_HYPERV_X2APIC') == '1':
        plugin += ',x2apic=on'
    args += ['-L', os.environ['POUF_BOOT_HYPERV_FIRMWARE'],
             '-plugin', plugin, '-d', 'plugin']
binary = os.environ['POUF_BOOT_HYPERV_QEMU']
os.execv(binary, [binary, *args])
