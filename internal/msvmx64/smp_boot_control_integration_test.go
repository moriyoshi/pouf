// SPDX-License-Identifier: MIT OR Apache-2.0

package msvmx64

import (
	"bytes"
	"context"
	"io"
	"os"
	"testing"
	"time"
)

// This compares boot to serial login with synthetic storage or a generic NVMe
// root. It does not assert cloud-init provisioning or general SMP safety.
func TestLinuxSMPBootControl(t *testing.T) {
	mode := os.Getenv("POUF_TEST_MSVM_X64_LINUX_BOOT_CONTROL")
	if mode == "" {
		t.Skip("set POUF_TEST_MSVM_X64_LINUX_BOOT_CONTROL and the x64 guest artifact paths")
	}
	if mode != "single" && mode != "smp-no-optical" && mode != "smp-ovf" && mode != "smp-nvme" && mode != "smp-nvme-no-net" {
		t.Fatal("boot control must be single, smp-no-optical, smp-ovf, smp-nvme or smp-nvme-no-net")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	var serial bytes.Buffer
	var serialOutput io.Writer = &serial
	if path := os.Getenv("POUF_TEST_MSVM_X64_SERIAL_LOG"); path != "" {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		serialOutput = io.MultiWriter(&serial, f)
	}
	nvme := mode == "smp-nvme" || mode == "smp-nvme-no-net"
	cfg := Config{
		Image: os.Getenv("POUF_TEST_MSVM_X64_CLOUD_IMAGE"), Firmware: os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE"),
		QEMU: os.Getenv("POUF_PLUGIN_QEMU"), QEMUData: os.Getenv("POUF_PLUGIN_FIRMWARE"),
		Plugin: os.Getenv("POUF_PLUGIN_VMBUS_LIBRARY"), MemoryMiB: 2048,
		ExpectSerial: "login:", Serial: serialOutput,
		smpProbe: mode != "single", smpSharedRAM: mode != "single",
		NVMeBoot: nvme, smpNVMeProbe: nvme, smpNoNetProbe: mode == "smp-nvme-no-net",
		ProvisioningMedia: mode == "smp-ovf",
	}
	if cfg.ProvisioningMedia {
		cfg.UserData = []byte("#cloud-config\n")
	}
	cfg.smpSharedRAMIO = os.Getenv("POUF_TEST_MSVM_X64_SHARED_RAM_IO") == "1"
	cfg.smpExternalMSI = os.Getenv("POUF_TEST_MSVM_X64_EXTERNAL_MSI") == "1"
	cfg.smpFixedMSIX = os.Getenv("POUF_TEST_MSVM_X64_FIXED_MSIX") == "1"
	cfg.smpWorkerPump = os.Getenv("POUF_TEST_MSVM_X64_WORKER_PUMP") == "1"
	cfg.smpDirectMSI = os.Getenv("POUF_TEST_MSVM_X64_DIRECT_MSI") == "1"
	result, err := Run(ctx, cfg)
	if fault := linuxKernelFault.Find(serial.Bytes()); fault != nil {
		t.Fatalf("Linux kernel fault %q: %+v: %v\n%s", fault, result, err, serial.Bytes())
	}
	if cfg.smpProbe {
		t.Logf("AP wake pipe consumed: %t", result.apWakeSeen)
	}
	if cfg.smpExternalMSI {
		t.Logf("external MSI deliveries: %d; routes programmed: %d", result.externalMSIDeliveries, result.externalMSIRoutes)
	}
	if cfg.smpWorkerPump {
		t.Logf("independent VMBus pump started: %t", result.workerPumpSeen)
	}
	if err != nil || !result.SourceUnchanged || !result.SerialMatched {
		t.Fatalf("Linux boot control %s: %+v: %v\n%s", mode, result, err, serial.Bytes())
	}
	if nvme && !bytes.Contains(serial.Bytes(), []byte("nvme0n1")) {
		t.Fatalf("Linux boot control %s did not report NVMe storage:\n%s", mode, serial.Bytes())
	}
	if !nvme && (!bytes.Contains(serial.Bytes(), []byte("Virtual Disk")) || !bytes.Contains(serial.Bytes(), []byte("hv_storvsc"))) {
		t.Fatalf("Linux boot control %s did not report synthetic storage:\n%s", mode, serial.Bytes())
	}
	if cfg.smpProbe && (result.CPUs != 2 || !result.sharedRAMAtomicsSeen || !bytes.Contains(serial.Bytes(), []byte("2 CPUs"))) {
		t.Fatalf("Linux boot control %s did not report two CPUs: %+v\n%s", mode, result, serial.Bytes())
	}
	if cfg.smpSharedRAMIO && !result.sharedRAMIOSeen {
		t.Fatal("shared RAM bulk I/O mode was not reported by the plugin")
	}
	if cfg.smpExternalMSI && result.externalMSIDeliveries == 0 {
		t.Fatal("external MSI bridge did not deliver an interrupt")
	}
	if cfg.smpWorkerPump && !result.workerPumpSeen {
		t.Fatal("independent VMBus pump was not started")
	}
	if cfg.smpNoNetProbe && result.NetVSPOpens != 0 {
		t.Fatalf("network device was opened in no-network control: %+v", result)
	}
	if cfg.ProvisioningMedia != result.ProvisioningMediaConfigured {
		t.Fatalf("Linux boot control %s optical setting mismatch: %+v", mode, result)
	}
}
