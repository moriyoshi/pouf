#!/usr/bin/env python3
"""Private single-vCPU ARM64 guest boot wrapper for the HVC diagnostic."""
import os
import sys

qemu = os.environ["POUF_ARM64_HVC_REAL_QEMU"]
plugin = os.environ["POUF_ARM64_HVC_BOOT_PLUGIN"]
args = sys.argv[1:]
if "-machine" in args:
    machine = args.index("-machine") + 1
    if not args[machine].startswith("virt,"):
        raise SystemExit("HVC guest diagnostic requires the ARM64 virt machine")
    args[machine] += ",gic-version=3"
    if os.environ.get("POUF_ARM64_HVC_AZURE_SMBIOS") == "1":
        args += ["-smbios", "type=0,vendor=Microsoft Corporation,version=Hyper-V UEFI Release v4.1,date=11/18/2026",
                 "-smbios", "type=2,manufacturer=Microsoft Corporation,product=Virtual Machine"]
    if args[args.index("-smp") + 1] != "1":
        raise SystemExit("HVC guest diagnostic requires one vCPU")
    plugin_args = plugin + ",guest=on"
    if os.environ.get("POUF_ARM64_HVC_SMCCC11") == "1":
        plugin_args += ",smccc11=on"
    if os.environ.get("POUF_ARM64_HVC_SMCCC12") == "1":
        plugin_args += ",smccc12=on"
    if os.environ.get("POUF_ARM64_HVC_KVP") == "1":
        plugin_args += ",kvp=on"
        if os.environ.get("POUF_ARM64_HVC_KVP_EXCHANGE") == "1":
            plugin_args += ",kvp-set-probe=on"
    if disk := os.environ.get("POUF_ARM64_HVC_TEST_DISK"):
        if "," in disk:
            raise SystemExit("diagnostic disk path cannot contain a comma")
        plugin_args += ",disk=" + disk
    if os.environ.get("POUF_ARM64_HVC_NET") == "1":
        index = args.index("-netdev")
        if args[index + 1] != "stream,id=pouf-net,server=off,addr.type=unix,addr.path=network.sock":
            raise SystemExit("unexpected diagnostic network backend")
        del args[index:index + 2]
        index = next(i for i in range(len(args) - 1) if args[i] == "-device" and args[i + 1].startswith("virtio-net-pci,netdev=pouf-net,"))
        del args[index:index + 2]
        args += ["-nic", "none"]
        plugin_args += ",net=on"
        if os.environ.get("POUF_ARM64_HVC_ASYNC_NET") == "1":
            args += ["-qtest", "unix:pouf-net-wake.sock,server=on,wait=off", "-qtest-log", "/dev/null"]
            plugin_args += ",async-net=on"
            if os.environ.get("POUF_ARM64_HVC_DELAYED_PROBE") == "1":
                plugin_args += ",delayed-probe=on"
    args += ["-plugin", plugin_args, "-d", "plugin"]
    if installer := os.environ.get("POUF_ARM64_HVC_INSTALL_DISK"):
        root = "virtio-blk-pci,drive=root,bootindex=0"
        if root not in args:
            raise SystemExit("ACPI installer requires the diagnostic virtio root")
        args[args.index(root)] = "virtio-blk-pci,drive=root,bootindex=1"
        args += ["-drive", "file=" + installer + ",if=none,id=poufacpi,format=raw,readonly=on",
                 "-device", "virtio-blk-pci,drive=poufacpi,bootindex=0"]
    if log := os.environ.get("POUF_ARM64_HVC_BOOT_LOG"):
        args += ["-D", log]
os.execv(qemu, [qemu, *args])
