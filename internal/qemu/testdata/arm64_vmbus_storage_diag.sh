#!/bin/sh
exec > /dev/console 2>&1
printf 'POUF_ARM64_HV_DIAG_BEGIN\n'
uname -r
printf 'POUF_ARM64_ACPI_DEVICE\n'
ls -l /sys/bus/acpi/devices/MSFT1000:00 2>&1
printf 'POUF_ARM64_MODPROBE_BEGIN\n'
timeout 20 modprobe -v hv_vmbus
printf 'POUF_ARM64_MODPROBE_RC=%s\n' "$?"
printf 'POUF_ARM64_STOR_BEGIN\n'
modprobe hv_storvsc
n=0
while [ ! -b /dev/sda ] && [ "$n" -lt 20 ]; do sleep 1; n=$((n+1)); done
if [ -b /dev/sda ] && [ "$(timeout 10 dd if=/dev/sda bs=512 skip=16 count=1 2>/dev/null | head -c 15)" = POUF_STOR_SEED ]; then
    printf 'POUF_ARM64_STOR_READ_OK\n'
    if printf POUF_STOR_WRITE | timeout 10 dd of=/dev/sda bs=512 seek=17 count=1 conv=notrunc,fsync 2>/dev/null; then printf 'POUF_ARM64_STOR_WRITE_OK\n'; else printf 'POUF_ARM64_STOR_WRITE_FAIL\n'; fi
else printf 'POUF_ARM64_STOR_READ_FAIL\n'; fi
printf 'POUF_ARM64_DMESG_BEGIN\n'
dmesg | tail -n 100
printf 'POUF_ARM64_HV_DIAG_DONE\n'
