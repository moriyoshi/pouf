#!/bin/sh
exec > /dev/console 2>&1
printf 'POUF_ARM64_HV_DIAG_BEGIN\n'
uname -r
printf 'POUF_ARM64_ACPI_DEVICE\n'
ls -l /sys/bus/acpi/devices/MSFT1000:00 2>&1
printf 'POUF_ARM64_MODPROBE_BEGIN\n'
timeout 20 modprobe -v hv_vmbus
printf 'POUF_ARM64_MODPROBE_RC=%s\n' "$?"
printf 'POUF_ARM64_DMESG_BEGIN\n'
dmesg | tail -n 100
printf 'POUF_ARM64_HV_DIAG_DONE\n'
