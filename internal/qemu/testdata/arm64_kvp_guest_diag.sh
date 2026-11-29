#!/bin/sh
exec > /dev/console 2>&1
printf 'POUF_KVP_DIAG_BEGIN\n'
printf 'POUF_KVP_VIRT='
systemd-detect-virt || true
printf 'POUF_KVP_VIRT_DEBUG_BEGIN\n'
SYSTEMD_LOG_LEVEL=debug systemd-detect-virt 2>&1 || true
printf 'POUF_KVP_HYPERVISOR_SYSFS_BEGIN\n'
for field in /sys/hypervisor/type /sys/hypervisor/uuid /proc/device-tree/hypervisor/compatible; do
    printf '%s=' "$field"
    if [ -r "$field" ]; then tr '\000' ' ' < "$field"; printf '\n'; else printf 'unavailable\n'; fi
done
printf 'POUF_KVP_DMI_BEGIN\n'
for field in bios_vendor bios_version sys_vendor product_name product_version board_vendor board_name; do
    printf '%s=' "$field"
    cat "/sys/class/dmi/id/$field" 2>/dev/null || printf 'unavailable\n'
done
printf 'POUF_KVP_SERVICE_BEGIN\n'
systemctl show hv-kvp-daemon.service -p ActiveState -p SubState -p Result -p ConditionResult 2>&1 || true
ls -l /dev/vmbus/hv_kvp /sys/devices/virtual/misc/vmbus\!hv_kvp 2>&1 || true
if ! systemctl is-active --quiet hv-kvp-daemon.service; then
    mkdir -p /var/lib/hyperv
    /usr/sbin/hv_kvp_daemon -n &
    daemon=$!
    sleep 8
    if kill -0 "$daemon" 2>/dev/null; then
        printf 'POUF_KVP_MANUAL_RUNNING\n'
    else
        printf 'POUF_KVP_MANUAL_EXITED\n'
    fi
fi
ls -la /var/lib/hyperv 2>&1 || true
if [ "${POUF_KVP_EXCHANGE:-0}" = 1 ]; then
    python3 - <<'PY'
from pathlib import Path
import time

path = Path('/var/lib/hyperv/.kvp_pool_0')
key = b'pouf.arm64.probe'
value = b'pouf-arm64-value'
for _ in range(90):
    try:
        data = path.read_bytes()
        if len(data) % 2560 == 0:
            for offset in range(0, len(data), 2560):
                record = data[offset:offset + 2560]
                if record[:512].split(b'\0', 1)[0] == key and record[512:].split(b'\0', 1)[0] == value:
                    print('POUF_KVP_SET_OK', flush=True)
                    # Keep the VM alive while the daemon's response returns
                    # to the host and the asynchronous request is polled.
                    time.sleep(3)
                    raise SystemExit(0)
    except OSError:
        pass
    time.sleep(1)
print('POUF_KVP_SET_FAIL', flush=True)
PY
fi
printf 'POUF_KVP_DIAG_DONE\n'
