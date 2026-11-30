// SPDX-License-Identifier: MIT OR Apache-2.0

package msvmx64

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

// This opt-in diagnostic expects a failed boot to reach the initramfs shell.
// It records guest state; passing it is not evidence of a successful boot.
func TestLinuxSMPInitramfsDiagnostic(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_X64_INITRAMFS_DIAGNOSTIC") != "1" {
		t.Skip("set POUF_TEST_MSVM_X64_INITRAMFS_DIAGNOSTIC=1 and x64 guest artifact paths")
	}
	var serial bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	cfg := Config{
		Image: os.Getenv("POUF_TEST_MSVM_X64_CLOUD_IMAGE"), Firmware: os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE"),
		QEMU: os.Getenv("POUF_PLUGIN_QEMU"), QEMUData: os.Getenv("POUF_PLUGIN_FIRMWARE"),
		Plugin: os.Getenv("POUF_PLUGIN_VMBUS_LIBRARY"), MemoryMiB: 2048, ProvisioningMedia: true,
		UserData: []byte("#cloud-config\n"), Serial: stopOnAzureBoot{&serial, cancel}, smpProbe: true,
		ExpectSerial: "POUF_INITRAMFS_DONE",
		SerialSteps:  []SerialStep{{Trigger: "(initramfs)", Input: `echo POUF_DIAGNOSTIC_BEGIN; echo MODULES_BEFORE; cat /proc/modules; echo INTERRUPTS; cat /proc/interrupts; echo DEVICES_BEFORE; for f in /dev/sd* /sys/bus/vmbus/devices/*; do echo "$f"; done; echo PARTITIONS_BEFORE; cat /proc/partitions; echo ACPI_DEVICES; for d in /sys/bus/acpi/devices/MSFT1000:*; do echo "$d"; for f in "$d/modalias" "$d/uevent"; do echo "$f"; cat "$f"; done; done; echo MODPROBE_PATH; command -v modprobe; cat /proc/sys/kernel/modprobe; echo MODULE_LOADER_PROCESSES; for f in /proc/[0-9]*/comm; do read -r n < "$f"; case "$n" in *udev*|*modprobe*|*kmod*|*insmod*) p=${f%/comm}; echo "$p $n"; cat "$p/wchan"; echo; cat "$p/status"; esac; done; echo LOAD_VMBUS; (modprobe -v hv_vmbus; echo VMBUS_STATUS=$?; modprobe -v hv_storvsc; echo STORAGE_STATUS=$?; modprobe -v hv_netvsc; echo NETWORK_STATUS=$?) > /tmp/pouf-modprobe.log 2>&1 & loader=$!; echo LOADER_PID=$loader; sleep 10; echo LOADER_OUTPUT; cat /tmp/pouf-modprobe.log; echo LOADER_STATE; for f in /proc/[0-9]*/comm; do read -r n < "$f"; case "$n" in *udev*|*modprobe*|*kmod*|*insmod*) p=${f%/comm}; echo "$p $n"; cat "$p/wchan"; echo; cat "$p/stack"; cat "$p/status"; esac; done; echo INTERRUPTS_AFTER; cat /proc/interrupts; echo MODULES_AFTER; cat /proc/modules; echo DEVICES_AFTER; for f in /dev/sd* /sys/bus/vmbus/devices/*; do echo "$f"; done; echo PARTITIONS_AFTER; cat /proc/partitions; printf 'POUF_INITRAMFS_%s\n' DONE` + "\r"}},
	}
	// Match the shared-RAM SMP diagnostic used by the cloud-init boot test.
	// This remains an experimental overlay path, not a general SMP guarantee.
	cfg.smpSharedRAM = os.Getenv("POUF_TEST_MSVM_X64_SMP_SHARED_RAM") == "1"
	result, err := Run(ctx, cfg)
	if !result.SourceUnchanged {
		t.Fatalf("initramfs diagnostic source changed: %+v: %v", result, err)
	}
	if bytes.Contains(serial.Bytes(), []byte("Datasource DataSourceAzure")) && errors.Is(err, context.Canceled) {
		t.Skip("guest booted successfully without entering initramfs")
	}
	if err != nil || !result.SerialMatched || result.SerialStepsSent != 1 {
		t.Fatalf("initramfs diagnostic: %+v: %v\n%s", result, err, serial.Bytes())
	}
	if cfg.smpSharedRAM && !result.sharedRAMAtomicsSeen {
		t.Fatal("shared RAM atomic mode was not reported by the plugin")
	}
	t.Logf("initramfs diagnostic output:\n%s", serial.Bytes())
}
