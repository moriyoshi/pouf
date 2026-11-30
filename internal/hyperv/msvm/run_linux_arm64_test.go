// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package msvm

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pouf/internal/hyperv/shutdown"
	"pouf/internal/hyperv/synic"
	"pouf/internal/provider/azure"
	"pouf/internal/report"
	"pouf/internal/verify"
)

func TestProvisioningFailureDiagnostics(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "provisioning.log"), []byte(strings.Repeat("x", 20<<10)+"guest failure"), 0600); err != nil {
		t.Fatal(err)
	}
	value := verify.Result{Checks: []report.Check{{Detail: "see provisioning.log"}}}
	r := provisioningResult(value, errors.New("failed"), dir)
	if len(r.Diagnostics) != 16<<10 || !r.DiagnosticsTruncated || !strings.HasSuffix(r.Diagnostics, "guest failure") || strings.Contains(r.Checks[0].Detail, "provisioning.log") {
		t.Fatalf("bad bounded diagnostics: %+v", r)
	}
	if value.Checks[0].Detail != "see provisioning.log" {
		t.Fatal("source checks were mutated")
	}
	if r := provisioningResult(value, nil, dir); r.Diagnostics != "" || r.DiagnosticsTruncated {
		t.Fatal("success exposed failure diagnostics")
	}
	if !errors.Is(provisioningError{cause: context.Canceled}, context.Canceled) {
		t.Fatal("provisioning error did not preserve cancellation")
	}
}

func TestGuestPowerOffClassification(t *testing.T) {
	step := synic.KVMARM64Step{Kind: synic.KVMARM64StepUnhandled, Reason: synic.KVMARM64ExitSystemEvent, SystemEvent: synic.KVMARM64SystemEventPowerOff}
	if !guestPowerOff(step) {
		t.Fatal("guest power-off rejected")
	}
	for _, tc := range []synic.KVMARM64Step{
		{Kind: synic.KVMARM64StepUnhandled, Reason: synic.KVMARM64ExitSystemEvent, SystemEvent: 2},
		{Kind: synic.KVMARM64StepUnhandled, Reason: synic.KVMARM64ExitSystemEvent, SystemEvent: 1, SystemEventData: []uint64{1}},
		{Kind: synic.KVMARM64StepUnhandled, Reason: synic.KVMARM64ExitSystemEvent, SystemEvent: 1, SystemEventData: []uint64{0, 1}},
		{Kind: synic.KVMARM64StepHandled, Reason: synic.KVMARM64ExitSystemEvent, SystemEvent: 1},
	} {
		if guestPowerOff(tc) {
			t.Fatalf("non-power-off event accepted: %+v", tc)
		}
	}
}

// A shutdown request that the device reports as timed out fails verification
// immediately, records the detail in the report, and stays failed after a
// late reply; pending and acknowledged requests do not fail the run.
func TestShutdownRequestTimeoutFailsFast(t *testing.T) {
	var request shutdown.PowerOffRequest // baseline: all counters zero
	for _, snapshot := range []shutdown.Snapshot{
		{Active: true, Requests: 1, Pending: true},
		{Active: true, Requests: 1, Acknowledgements: 1},
	} {
		var result Result
		if err := checkShutdownRequest(&result, request, snapshot); err != nil || result.ShutdownError != "" {
			t.Fatalf("%+v failed verification: %v %q", snapshot, err, result.ShutdownError)
		}
	}
	for _, snapshot := range []shutdown.Snapshot{
		{Active: true, Requests: 1, Timeouts: 1, TimedOut: true},
		{Active: true, Requests: 1, Timeouts: 1, TimedOut: true, LateReplies: 1},
	} {
		var result Result
		err := checkShutdownRequest(&result, request, snapshot)
		if !errors.Is(err, shutdown.ErrRequestTimedOut) || !strings.Contains(err.Error(), "within 10s") || result.ShutdownError != shutdown.ErrRequestTimedOut.Error() {
			t.Fatalf("%+v: %v %q", snapshot, err, result.ShutdownError)
		}
	}
}

func TestFabricReadinessRequiresCurrentStateAndAgentEvidence(t *testing.T) {
	fabric := azure.FabricSnapshot{Ready: 1, NotReady: 1, LastState: "NotReady", VMSettingsUnsupported: 1, HostingConfigs: 1, SharedConfigs: 1}
	if fabricReady(fabric, true) {
		t.Fatal("stale Ready report accepted")
	}
	fabric.LastState = "Ready"
	if !fabricReady(fabric, true) {
		t.Fatal("recovered Ready state rejected")
	}
	fabric.SharedConfigs = 0
	if fabricReady(fabric, true) || !fabricReady(fabric, false) {
		t.Fatal("agent evidence not enforced")
	}
}

func TestFirmwareBootEventsBounded(t *testing.T) {
	var result Result
	payload := make([]byte, 24)
	binary.LittleEndian.PutUint32(payload, 0x10005)
	binary.LittleEndian.PutUint64(payload[8:], 42)
	channel := synic.MSVMFirmwareEventChannel{Events: []synic.MSVMFirmwareEvent{{ID: 2, Payload: payload}, {ID: 1, Payload: payload[:3]}}}
	for i := 0; i < 66; i++ {
		channel.Events = append(channel.Events, synic.MSVMFirmwareEvent{ID: 1, Payload: payload})
	}
	result.recordFirmwareBootEvents(channel)
	if len(result.FirmwareBootEvents) != 64 || result.FirmwareBootEventsDropped != 2 || result.FirmwareBootEvents[0] != (FirmwareBootEvent{Status: 0x10005, ExtendedStatus: 42}) {
		t.Fatalf("unexpected boot events: %+v", result)
	}
}

type cancelOnKernel struct{ cancel context.CancelFunc }

func (w cancelOnKernel) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("Booting Linux on physical CPU")) {
		w.cancel()
	}
	return len(p), nil
}

func TestAzureARM64Provisioning(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_RUNNER") != "1" {
		t.Skip("set POUF_TEST_MSVM_RUNNER=1 with firmware and image")
	}
	firmware, image := os.Getenv("POUF_TEST_MSVM_ARM64"), os.Getenv("POUF_TEST_MSVM_LINUX_IMAGE")
	if firmware == "" || image == "" {
		t.Fatal("firmware and image paths required")
	}
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "failed-assertion"}[fail], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			command := `test "$(cat /var/tmp/pouf-msvm-verification)" = ready && sudo test -r /sys/firmware/acpi/tables/SPCR && test -c /dev/vmbus/hv_kvp && test -L /sys/bus/vmbus/drivers/hv_storvsc/00000000-0000-2222-3333-123456789abc && test -L /sys/bus/vmbus/drivers/hv_netvsc/fdb1d8c1-1111-2222-3333-123456789abc && root=$(findmnt -n -o SOURCE /) && disk=$(lsblk -no PKNAME "$root") && test -n "$disk" && readlink -f "/sys/class/block/$disk/device" | grep -Fq 00000000-0000-2222-3333-123456789abc`
			if fail {
				command = "printf 'pouf-expected-failure-diagnostic\\n' >&2; exit 7"
			}
			result, err := Run(ctx, Config{Image: image, Firmware: firmware, TempRoot: t.TempDir(), SerialConsole: true, VerifyProvisioning: true, AssertCommands: []string{command}, Azure: azure.Config{UserData: []byte("#cloud-config\nwrite_files:\n - path: /var/tmp/pouf-msvm-verification\n   content: ready\n")}})
			if (err != nil) != fail || result.Provisioning == nil || result.Provisioning.Verified == fail || !result.SourceUnchanged || result.SerialMatched {
				t.Fatalf("verification: %+v: %v", result, err)
			}
			if result.DiskIO.Opens == 0 || result.DiskIO.Reads == 0 || result.DiskIO.BytesRead == 0 {
				t.Fatalf("missing root-disk I/O evidence: %+v", result.DiskIO)
			}
			if result.KVP.Opens == 0 {
				t.Fatalf("guest did not open KVP: %+v", result.KVP)
			}
			if len(result.FirmwareBootEvents) == 0 || result.FirmwareBootEvents[0].Status != 0x10005 {
				t.Fatalf("missing firmware boot event: %+v", result.FirmwareBootEvents)
			}
			if result.Provisioning.HostKeyFingerprint == "" || result.Provisioning.Evidence == nil || !result.Provisioning.Evidence.CurrentBoot || result.Provisioning.Evidence.InstanceID != result.VMID {
				t.Fatalf("missing current guest evidence: %+v", result.Provisioning)
			}
			if fail && !strings.Contains(result.Provisioning.Diagnostics, "pouf-expected-failure-diagnostic") {
				t.Fatalf("missing guest failure diagnostics: %+v", result.Provisioning)
			}
			var workload report.Status
			for _, check := range result.Provisioning.Checks {
				if check.Name == "workload-1" {
					workload = check.Status
				}
			}
			want := report.Passed
			if fail {
				want = report.Failed
			}
			if workload != want {
				t.Fatalf("workload check: got %s, want %s", workload, want)
			}
		})
	}
}

func TestAzureARM64NetworkReopen(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_RUNNER") != "1" {
		t.Skip("set POUF_TEST_MSVM_RUNNER=1 with firmware and image")
	}
	firmware, image := os.Getenv("POUF_TEST_MSVM_ARM64"), os.Getenv("POUF_TEST_MSVM_LINUX_IMAGE")
	if firmware == "" || image == "" {
		t.Fatal("firmware and image paths required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	result, err := Run(ctx, Config{Image: image, Firmware: firmware, TempRoot: t.TempDir(), VerifyProvisioning: true, VerifyNetworkReopen: true})
	if err != nil || !result.SourceUnchanged || result.Provisioning == nil || !result.Provisioning.Verified || result.Network.MetadataRequests < 2 {
		t.Fatalf("network reopen: %+v: %v", result, err)
	}
	for _, check := range result.Provisioning.Checks {
		if check.Name == "azure-network-reopen" && check.Status == report.Passed {
			return
		}
	}
	t.Fatalf("missing network reopen check: %+v", result.Provisioning.Checks)
}

// This verifies cloud-init, guest agent fallback and KVP external-pool set/delete.
func TestAzureARM64UbuntuAzureImage(t *testing.T) {
	testAzureARM64UbuntuAzureImage(t, os.Getenv("POUF_TEST_MSVM_ARM64"), false)
}

func TestAzureARM64GuestShutdown(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_SHUTDOWN") != "1" {
		t.Skip("set POUF_TEST_MSVM_SHUTDOWN=1 with firmware and Ubuntu image")
	}
	firmware, image := os.Getenv("POUF_TEST_MSVM_ARM64"), os.Getenv("POUF_TEST_MSVM_UBUNTU_IMAGE")
	if firmware == "" || image == "" {
		t.Fatal("firmware and Ubuntu image paths required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	var serial bytes.Buffer
	var output io.Writer = &serial
	if os.Getenv("POUF_TEST_MSVM_SERIAL") == "1" {
		output = io.MultiWriter(output, os.Stderr)
	}
	result, err := Run(ctx, Config{Image: image, Firmware: firmware, TempRoot: t.TempDir(), MemoryMiB: 1024, Serial: output, VerifyProvisioning: true, VerifyShutdown: true, TimeSync: true})
	if err != nil || !result.GuestPoweredOff || !result.SourceUnchanged || result.Provisioning == nil || !result.Provisioning.Verified {
		t.Fatalf("guest shutdown: %+v: %v\nserial: %s", result, err, serial.String())
	}
	if result.Shutdown == nil || result.Shutdown.Negotiations == 0 || result.Shutdown.Requests != 1 || result.Shutdown.Acknowledgements != 1 {
		t.Fatalf("missing shutdown protocol evidence: %+v", result.Shutdown)
	}
	if result.TimeSync == nil || result.TimeSync.Replies == 0 {
		t.Fatalf("time synchronization did not coexist with shutdown: %+v", result.TimeSync)
	}
	t.Logf("guest acknowledged shutdown and powered off: %+v", result.Shutdown)
}

func TestAzureARM64UbuntuReleasedFirmware(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_RELEASE_FIRMWARE") == "" {
		t.Skip("set POUF_TEST_MSVM_RELEASE_FIRMWARE")
	}
	testAzureARM64UbuntuAzureImage(t, os.Getenv("POUF_TEST_MSVM_RELEASE_FIRMWARE"), true)
}

func testAzureARM64UbuntuAzureImage(t *testing.T, firmware string, compat bool) {
	t.Helper()
	if os.Getenv("POUF_TEST_MSVM_RUNNER") != "1" || os.Getenv("POUF_TEST_MSVM_UBUNTU_IMAGE") == "" {
		t.Skip("set POUF_TEST_MSVM_RUNNER=1 and POUF_TEST_MSVM_UBUNTU_IMAGE")
	}
	if firmware == "" {
		t.Fatal("firmware path required")
	}
	var original []byte
	if compat {
		var err error
		original, err = os.ReadFile(firmware)
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	memoryMiB := 1024
	if value := os.Getenv("POUF_TEST_MSVM_MEMORY_MIB"); value != "" {
		var parseErr error
		memoryMiB, parseErr = strconv.Atoi(value)
		if parseErr != nil || memoryMiB < 128 || memoryMiB > 3072 {
			t.Fatal("invalid POUF_TEST_MSVM_MEMORY_MIB")
		}
	}
	cpus := 1
	if value := os.Getenv("POUF_TEST_MSVM_CPUS"); value != "" {
		parsed, parseErr := strconv.Atoi(value)
		cpus = parsed
		if parseErr != nil || cpus < 1 || cpus > 8 {
			t.Fatal("invalid POUF_TEST_MSVM_CPUS")
		}
	}
	command := `test -c /dev/vmbus/hv_kvp && sudo test -f /var/lib/hyperv/.kvp_pool_1 && test -L /sys/bus/vmbus/drivers/hv_netvsc/fdb1d8c1-1111-2222-3333-123456789abc && root=$(findmnt -n -o SOURCE /) && disk=$(lsblk -no PKNAME "$root") && test -n "$disk" && readlink -f "/sys/class/block/$disk/device" | grep -Fq 00000000-0000-2222-3333-123456789abc && grep -Eq '^Msft[[:space:]]*$' "/sys/class/block/$disk/device/vendor" && grep -Eq '^Virtual Disk[[:space:]]*$' "/sys/class/block/$disk/device/model" && grep -Eq '^Msft[[:space:]]*$' /sys/class/block/sr0/device/vendor && grep -Eq '^Virtual CD/ROM[[:space:]]*$' /sys/class/block/sr0/device/model`
	if cpus > 1 {
		command += ` && test "$(cat /sys/devices/system/cpu/online)" = 0-` + strconv.Itoa(cpus-1) + ` && python3 -c 'import os,ctypes; assert all(os.sched_setaffinity(0,{i}) is None and ctypes.CDLL(None).sched_getcpu()==i for i in range(` + strconv.Itoa(cpus) + `))'`
	}
	if memoryMiB > 1024 {
		command += ` && memtotal=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo) && echo "MemTotalKiB=$memtotal" && test "$memtotal" -ge ` + strconv.Itoa((memoryMiB-256)*1024)
		boundary := uint64(1 << 30)
		if memoryMiB > 2048 {
			boundary = 2 << 30
		}
		command += ` && sudo -n python3 - ` + strconv.FormatUint(boundary, 10) + ` <<'PYMEM'
import ctypes,mmap,os,struct,sys
boundary=int(sys.argv[1])
page=os.sysconf("SC_PAGE_SIZE")
fd=os.open("/proc/self/pagemap",os.O_RDONLY)
blocks=[]
found=False
highest=0
try:
    for i in range(8):
        block=mmap.mmap(-1,256*1024*1024)
        blocks.append(block)
        for pos in range(0,len(block),page):
            block[pos]=(pos//page+i)%251
        addr=ctypes.addressof(ctypes.c_char.from_buffer(block))
        for pos in range(0,len(block),256*page):
            entry=struct.unpack("Q",os.pread(fd,8,((addr+pos)//page)*8))[0]
            phys=(entry&((1<<55)-1))*page
            highest=max(highest,phys)
            if entry>>63 and phys >= boundary:
                assert block[pos]==(pos//page+i)%251
                found=True
                break
        if found:
            break
    assert found, "no writable guest RAM found above %d; highest %d" % (boundary,highest)
finally:
    os.close(fd)
    for block in blocks:
        block.close()
PYMEM`
	}
	var serial io.Writer
	if os.Getenv("POUF_TEST_MSVM_SERIAL") == "1" {
		serial = os.Stderr
	}
	verifyTimeSync := os.Getenv("POUF_TEST_MSVM_TIME_SYNC") == "1"
	verifyPTP := os.Getenv("POUF_TEST_MSVM_TIME_SYNC_PTP") == "1"
	withoutPTP := os.Getenv("POUF_TEST_MSVM_TIME_SYNC_PTP_DISABLED") == "1"
	if verifyPTP && !verifyTimeSync {
		t.Fatal("PTP verification requires POUF_TEST_MSVM_TIME_SYNC=1")
	}
	if withoutPTP && (verifyTimeSync || verifyPTP) {
		t.Fatal("disabled-service control cannot enable time synchronization")
	}
	commands := []string{command}
	diskSizeMiB := 0
	if value := os.Getenv("POUF_TEST_MSVM_DISK_SIZE_MIB"); value != "" {
		var parseErr error
		diskSizeMiB, parseErr = strconv.Atoi(value)
		if parseErr != nil || diskSizeMiB < 1 || diskSizeMiB > 1048576 {
			t.Fatal("invalid POUF_TEST_MSVM_DISK_SIZE_MIB")
		}
		commands = append(commands, fmt.Sprintf(`set -eu
root=$(findmnt -n -o SOURCE /)
disk=$(lsblk -no PKNAME "$root")
test -n "$disk"
test "$(cat /sys/class/block/$disk/size)" = %d`, int64(diskSizeMiB)*2048))
	}
	if os.Getenv("POUF_TEST_MSVM_SCSI_INFO_PAGE") == "1" {
		commands = append(commands, `set -eu
root=$(findmnt -n -o SOURCE /)
disk=$(lsblk -no PKNAME "$root")
test -n "$disk"
sudo -n python3 - "/dev/$disk" <<'PY'
import ctypes, os, sys
class SGIO(ctypes.Structure):
    _fields_ = [('interface_id', ctypes.c_int), ('direction', ctypes.c_int),
        ('cmd_len', ctypes.c_ubyte), ('max_sense', ctypes.c_ubyte), ('iovecs', ctypes.c_ushort),
        ('data_len', ctypes.c_uint), ('data', ctypes.c_void_p), ('cmd', ctypes.c_void_p),
        ('sense', ctypes.c_void_p), ('timeout', ctypes.c_uint), ('flags', ctypes.c_uint),
        ('pack_id', ctypes.c_int), ('user', ctypes.c_void_p), ('status', ctypes.c_ubyte),
        ('masked', ctypes.c_ubyte), ('message', ctypes.c_ubyte), ('sense_len', ctypes.c_ubyte),
        ('host_status', ctypes.c_ushort), ('driver_status', ctypes.c_ushort),
        ('residual', ctypes.c_int), ('duration', ctypes.c_uint), ('info', ctypes.c_uint)]
fd = os.open(sys.argv[1], os.O_RDONLY)
try:
    libc = ctypes.CDLL(None, use_errno=True)
    for ten in (False, True):
        for control in (0, 1, 2):
            raw = ([0x5a, 8, control << 6 | 0x1c, 0, 0, 0, 0, 0, 64, 0] if ten
                   else [0x1a, 8, control << 6 | 0x1c, 0, 64, 0])
            cmd = (ctypes.c_ubyte * len(raw))(*raw)
            sense = (ctypes.c_ubyte * 32)(); data = (ctypes.c_ubyte * 64)()
            req = SGIO(interface_id=ord('S'), direction=-3, cmd_len=len(raw), max_sense=32,
                       data_len=64, data=ctypes.addressof(data), cmd=ctypes.addressof(cmd),
                       sense=ctypes.addressof(sense), timeout=10000)
            if libc.ioctl(fd, 0x2285, ctypes.byref(req)) != 0:
                raise OSError(ctypes.get_errno(), 'SG_IO')
            header = 8 if ten else 4
            page = bytes(data)[header:header+12]
            assert req.status == 0 and req.host_status == 0 and req.residual == 64-header-12, (raw, req.status, req.host_status, req.residual)
            assert page == bytes([0x1c, 10, 0 if control == 1 else 8]) + bytes(9), (raw, page.hex())
finally:
    os.close(fd)
PY`)

	}
	if os.Getenv("POUF_TEST_MSVM_SCSI_SAVED") == "1" {
		commands = append(commands, `set -eu
root=$(findmnt -n -o SOURCE /)
disk=$(lsblk -no PKNAME "$root")
test -n "$disk"
sudo -n python3 - "/dev/$disk" <<'PY'
import ctypes, os, sys
class SGIO(ctypes.Structure):
    _fields_ = [('interface_id', ctypes.c_int), ('direction', ctypes.c_int),
        ('cmd_len', ctypes.c_ubyte), ('max_sense', ctypes.c_ubyte), ('iovecs', ctypes.c_ushort),
        ('data_len', ctypes.c_uint), ('data', ctypes.c_void_p), ('cmd', ctypes.c_void_p),
        ('sense', ctypes.c_void_p), ('timeout', ctypes.c_uint), ('flags', ctypes.c_uint),
        ('pack_id', ctypes.c_int), ('user', ctypes.c_void_p), ('status', ctypes.c_ubyte),
        ('masked', ctypes.c_ubyte), ('message', ctypes.c_ubyte), ('sense_len', ctypes.c_ubyte),
        ('host_status', ctypes.c_ushort), ('driver_status', ctypes.c_ushort),
        ('residual', ctypes.c_int), ('duration', ctypes.c_uint), ('info', ctypes.c_uint)]
fd = os.open(sys.argv[1], os.O_RDONLY)
try:
    libc = ctypes.CDLL(None, use_errno=True)
    outcomes = []
    valid = True
    for raw, asc, size in [([0x5a, 8, 0xc8, 0, 0, 0, 0, 0, 64, 0], 0x39, 64),
                           ([0x12, 1, 0xff, 0, 64, 0], 0x24, 64),
                           ([0x25, 1, 0, 0, 0, 0, 0, 0, 0, 0], 0x24, 8),
                           ([0x28, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 1, 0], 0x21, 512)]:
        cmd = (ctypes.c_ubyte * len(raw))(*raw)
        sense = (ctypes.c_ubyte * 32)(); data = (ctypes.c_ubyte * size)()
        req = SGIO(interface_id=ord('S'), direction=-3, cmd_len=len(raw), max_sense=32,
                   data_len=size, data=ctypes.addressof(data), cmd=ctypes.addressof(cmd),
                   sense=ctypes.addressof(sense), timeout=10000)
        if libc.ioctl(fd, 0x2285, ctypes.byref(req)) != 0:
            raise OSError(ctypes.get_errno(), 'SG_IO')
        outcomes.append((raw[0], req.status, req.driver_status, req.sense_len,
                         req.residual, bytes(sense).hex()))
        if req.status != 2 or sense[2] & 15 != 5 or sense[12] != asc:
            valid = False
            print('unexpected SCSI result:', outcomes[-1], flush=True)
    assert valid, outcomes
finally:
    os.close(fd)
PY`)

	}
	if os.Getenv("POUF_TEST_MSVM_OPTICAL_LOAD_EJECT") == "1" {
		commands = append(commands, `sudo -n python3 - <<'PY'
import ctypes, os
class SGIO(ctypes.Structure):
    _fields_ = [('interface_id', ctypes.c_int), ('direction', ctypes.c_int),
        ('cmd_len', ctypes.c_ubyte), ('max_sense', ctypes.c_ubyte), ('iovecs', ctypes.c_ushort),
        ('data_len', ctypes.c_uint), ('data', ctypes.c_void_p), ('cmd', ctypes.c_void_p),
        ('sense', ctypes.c_void_p), ('timeout', ctypes.c_uint), ('flags', ctypes.c_uint),
        ('pack_id', ctypes.c_int), ('user', ctypes.c_void_p), ('status', ctypes.c_ubyte),
        ('masked', ctypes.c_ubyte), ('message', ctypes.c_ubyte), ('sense_len', ctypes.c_ubyte),
        ('host_status', ctypes.c_ushort), ('driver_status', ctypes.c_ushort),
        ('residual', ctypes.c_int), ('duration', ctypes.c_uint), ('info', ctypes.c_uint)]
fd = os.open('/dev/sr0', os.O_RDONLY | os.O_NONBLOCK)
try:
    before = os.pread(fd, 2048, 16 * 2048)
    assert before[1:6] == b'CD001', before[:8]
    libc = ctypes.CDLL(None, use_errno=True)
    for raw, expected in [([0x1b, 0, 0, 0, 3, 0], 0),
                          ([0x1b, 0, 0, 0, 2, 0], 0x53),
                          ([0, 0, 0, 0, 0, 0], 0)]:
        cmd = (ctypes.c_ubyte * 6)(*raw)
        sense = (ctypes.c_ubyte * 32)()
        req = SGIO(interface_id=ord('S'), direction=-1, cmd_len=6, max_sense=32,
                   cmd=ctypes.addressof(cmd), sense=ctypes.addressof(sense), timeout=10000)
        if libc.ioctl(fd, 0x2285, ctypes.byref(req)) != 0:
            raise OSError(ctypes.get_errno(), 'SG_IO')
        print('optical command', raw, 'status', req.status, 'sense', bytes(sense).hex(), flush=True)
        assert req.host_status == 0 and (req.status == 0 if expected == 0 else
               req.status == 2 and req.sense_len >= 14 and sense[2] & 15 == 5 and sense[12] == expected)
    assert os.pread(fd, 2048, 16 * 2048) == before
finally:
    os.close(fd)
PY`)
	}
	channelRebind := os.Getenv("POUF_TEST_MSVM_NETWORK_REBIND") == "1"
	rebindCount := 1
	if value := os.Getenv("POUF_TEST_MSVM_NETWORK_REBIND_COUNT"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 5 || !channelRebind {
			t.Fatal("network rebind count must be between 1 and 5 and requires the rebind check")
		}
		rebindCount = parsed
	}
	var rebindIndices []int
	if channelRebind {
		const metadata = `python3 -c 'import urllib.request,uuid; r=urllib.request.Request("http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-08-01&format=text",headers={"Metadata":"true"}); uuid.UUID(urllib.request.build_opener(urllib.request.ProxyHandler({})).open(r,timeout=5).read().decode().strip())'`
		for i := 0; i < rebindCount; i++ {
			rebindIndices = append(rebindIndices, len(commands))
			commands = append(commands, `sudo -n sh -c 'set -e; dir=/sys/bus/vmbus/drivers/hv_netvsc; id=fdb1d8c1-1111-2222-3333-123456789abc; echo "$id" > "$dir/unbind"; sleep 2; echo "$id" > "$dir/bind"; test -L "$dir/$id"'`, metadata)
		}
	}
	if withoutPTP {
		commands = append(commands, "test ! -e /dev/ptp_hyperv")
	}
	if verifyPTP {
		// The host bounds are deliberately wider than the VM boot time. The
		// guest then checks the Hyper-V PTP clock independently of a deliberate
		// temporary change to CLOCK_REALTIME and restores its original time.
		const probe = `import email.utils, os, time, urllib.request
fd = os.open('/dev/ptp_hyperv', os.O_RDONLY)
try:
    clock = ((~fd) << 3) | 3
    name = os.path.basename(os.path.realpath('/dev/ptp_hyperv'))
    assert open('/sys/class/ptp/' + name + '/clock_name').read().strip() == 'hyperv'
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    url = 'http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-08-01&format=text'
    def compare_host():
        before = time.clock_gettime(clock)
        request = urllib.request.Request(url, headers={'Metadata': 'true'})
        with opener.open(request, timeout=3) as response:
            server = email.utils.parsedate_to_datetime(response.headers['Date']).timestamp()
            response.read()
        after = time.clock_gettime(clock)
        assert 0 <= after - before < 2, (before, after)
        assert before - 2 <= server <= after + 1, (before, server, after)
    host_time = time.clock_gettime(clock)
    realtime = time.time()
    start = time.monotonic()
    assert HOST_MIN <= host_time <= HOST_MAX, (host_time, HOST_MIN, HOST_MAX)
    assert abs(host_time - realtime) < 2, (host_time, realtime)
    compare_host()
    try:
        time.clock_settime(time.CLOCK_REALTIME, realtime + 60)
        assert time.time() - time.clock_gettime(clock) > 55
        compare_host()
        time.sleep(6.2)
        elapsed = time.monotonic() - start
        after = time.clock_gettime(clock)
        assert abs((after - host_time) - elapsed) < 1, (host_time, after, elapsed)
    finally:
        time.clock_settime(time.CLOCK_REALTIME, realtime + time.monotonic() - start)
finally:
    os.close(fd)
`
		started := time.Now().Unix()
		script := strings.NewReplacer("HOST_MIN", strconv.FormatInt(started-10, 10), "HOST_MAX", strconv.FormatInt(started+310, 10)).Replace(probe)
		encoded := base64.StdEncoding.EncodeToString([]byte(script))
		commands = append(commands, `sudo -n python3 -c 'import base64;exec(base64.b64decode("`+encoded+`"))'`)
	}
	var opens atomic.Uint64
	beforeRebind, afterRebind := make([]atomic.Uint64, len(rebindIndices)), make([]atomic.Uint64, len(rebindIndices))
	var onOpen func()
	var onAssertion func(int, bool)
	if channelRebind {
		onOpen = func() { opens.Add(1) }
		onAssertion = func(index int, done bool) {
			for i, rebindIndex := range rebindIndices {
				if index == rebindIndex {
					if done {
						afterRebind[i].Store(opens.Load())
					} else {
						beforeRebind[i].Store(opens.Load())
					}
				}
			}
		}
	}
	result, err := Run(ctx, Config{Serial: serial, Image: os.Getenv("POUF_TEST_MSVM_UBUNTU_IMAGE"), Firmware: firmware, ReleasedFirmwareCompat: compat, TempRoot: t.TempDir(), MemoryMiB: memoryMiB, DiskSizeMiB: diskSizeMiB, CPUs: cpus, VerifyProvisioning: true, VerifyNetworkReopen: true, VerifyAgentGoalState: true, VerifyKVPExchange: true, VerifyKVPGet: os.Getenv("POUF_TEST_MSVM_KVP_GET") == "1", VerifyStorageIO: true, TimeSync: verifyTimeSync, AssertCommands: commands, onNetworkLeaseOpen: onOpen, onAssertion: onAssertion})
	if diskSizeMiB != 0 && result.GuestDiskSizeBytes != int64(diskSizeMiB)<<20 {
		t.Fatalf("guest disk capacity: %d", result.GuestDiskSizeBytes)
	}
	if compat {
		after, readErr := os.ReadFile(firmware)
		if readErr != nil || !bytes.Equal(original, after) {
			t.Fatalf("source firmware changed: %v", readErr)
		}
	}
	if compat && (result.FirmwareConduit != "released-legacy-smccc-compat" || result.FirmwareSHA256 != synic.ReleasedMSVMARM64SHA256) {
		t.Fatalf("released firmware identity: %+v: %v", result, err)
	}
	if err != nil || result.MemoryMiB != memoryMiB || result.CPUs != cpus || !result.SourceUnchanged || result.Provisioning == nil || !result.Provisioning.Verified || result.Provisioning.Evidence == nil || !result.Provisioning.Evidence.CurrentBoot || len(result.Provisioning.Evidence.Errors) != 0 || result.DiskIO.Syncs == 0 || !result.KVP.Active || result.KVP.Negotiations == 0 || result.KVP.Requests < 4 || result.KVP.Replies < 4 || result.Network.MetadataRequests < 2 || result.Network.HostPluginRequests == 0 || result.Fabric.VMSettingsUnsupported == 0 || result.Fabric.HostingConfigs == 0 || result.Fabric.SharedConfigs == 0 || result.Fabric.LastState != "Ready" {
		if result.Provisioning != nil {
			t.Logf("provisioning diagnostics: %s", result.Provisioning.Diagnostics)
		}
		t.Fatalf("Ubuntu Azure provisioning: %+v: %v", result, err)
	}
	if verifyTimeSync && (result.TimeSync == nil || !result.TimeSync.Active || result.TimeSync.Negotiations == 0 || result.TimeSync.Replies < 2) {
		t.Fatalf("guest did not respond to time synchronization: %+v", result.TimeSync)
	}
	if channelRebind {
		for i := range rebindIndices {
			before, after := beforeRebind[i].Load(), afterRebind[i].Load()
			if before == 0 || after <= before {
				t.Fatalf("guest rebind %d did not reopen its VMBus network lease: before=%d after=%d", i+1, before, after)
			}
			t.Logf("VMBus network rebind %d: before=%d after=%d", i+1, before, after)
		}
		if result.Network.MetadataRequests < uint64(rebindCount+2) {
			t.Fatalf("missing metadata requests after network rebinds: %+v", result.Network)
		}
	}
	if verifyTimeSync {
		t.Logf("time synchronization: framework=%d version=%d requests=%d replies=%d", result.TimeSync.FrameworkVersion, result.TimeSync.MessageVersion, result.TimeSync.Requests, result.TimeSync.Replies)
	}
	for _, check := range result.Provisioning.Checks {
		if check.Name == "azure-storage-io" && check.Status == report.Passed {
			for _, other := range result.Provisioning.Checks {
				if other.Name == "azure-kvp-exchange" && other.Status == report.Passed {
					return
				}
			}
		}
	}
	t.Fatalf("missing storage or KVP exchange check: %+v", result.Provisioning.Checks)
}

// This diagnostic checks an ARM64 installer kernel that lacks a VMBus
// attachment. It does not claim a successful userspace boot.
func TestAzureARM64NetBSDInstaller(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_RUNNER") != "1" || os.Getenv("POUF_TEST_MSVM_NETBSD_IMAGE") == "" {
		t.Skip("set POUF_TEST_MSVM_RUNNER=1 and POUF_TEST_MSVM_NETBSD_IMAGE")
	}
	firmware := os.Getenv("POUF_TEST_MSVM_ARM64")
	if firmware == "" {
		t.Fatal("firmware path required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	var serial bytes.Buffer
	result, err := Run(ctx, Config{Image: os.Getenv("POUF_TEST_MSVM_NETBSD_IMAGE"), Firmware: firmware, TempRoot: t.TempDir(), SerialConsole: true, Serial: &serial, SerialInputAfter: "root device:", SerialInput: []byte("?\n"), SerialInputDelay: 100 * time.Millisecond, ExpectSerial: "use one of:"})
	if err != nil || !result.SourceUnchanged || !result.SerialMatched || result.SerialInputBytes != 2 {
		t.Fatalf("NetBSD kernel diagnosis: %+v: %v\n%s", result, err, serial.String())
	}
	if result.DiskIO.Reads == 0 || result.DiskIO.BytesRead == 0 {
		t.Fatalf("firmware did not read the synthetic boot disk: %+v", result.DiskIO)
	}
	if len(result.GuestDiagnostics) != 1 || !strings.Contains(result.GuestDiagnostics[0], "VMBus") {
		t.Fatalf("missing VMBus boot diagnostic: %+v", result.GuestDiagnostics)
	}
	version := os.Getenv("POUF_TEST_MSVM_NETBSD_VERSION")
	if version == "" {
		version = "11.1"
	}
	for _, want := range []string{"NetBSD " + version + " (GENERIC64)", "plcom0: console", "VMBS (MSFT1000) at acpi0 not configured", "boot device: <unknown>", "root device: ?"} {
		if !bytes.Contains(serial.Bytes(), []byte(want)) {
			t.Fatalf("missing %q in serial output:\n%s", want, serial.String())
		}
	}
	t.Logf("NetBSD %s reached the kernel from the synthetic boot disk (%d reads, %d bytes); VMBus did not attach", version, result.DiskIO.Reads, result.DiskIO.BytesRead)
}

func TestAzureARM64Boot(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_RUNNER") != "1" {
		t.Skip("set POUF_TEST_MSVM_RUNNER=1 with firmware and image")
	}
	firmware, image := os.Getenv("POUF_TEST_MSVM_ARM64"), os.Getenv("POUF_TEST_MSVM_LINUX_IMAGE")
	if firmware == "" || image == "" {
		t.Fatal("firmware and image paths required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	verifyNetwork := os.Getenv("POUF_TEST_MSVM_VERIFY_GUEST_NETWORK") == "1"
	result, err := Run(ctx, Config{Image: image, Firmware: firmware, TempRoot: t.TempDir(), ExpectSerial: "POUF_RUNNER_READY", VerifyGuestNetwork: verifyNetwork, Azure: azure.Config{UserData: []byte("#cloud-config\nruncmd:\n - [ sh, -c, 'echo POUF_RUNNER_READY > /dev/console' ]\n")}})
	if err != nil {
		t.Fatalf("boot failed: %+v: %v", result, err)
	}
	if !result.SerialMatched || !result.SourceUnchanged || result.Network.DHCPACKs == 0 || result.Network.MetadataRequests == 0 || result.Fabric.Ready == 0 {
		t.Fatalf("missing guest evidence: %+v", result)
	}
	if verifyNetwork && (!result.GuestNetworkCheck || !result.GuestNetworkVerified) {
		t.Fatalf("post-serial guest network probe missing: %+v", result)
	}
	t.Logf("Azure guest booted: DHCP=%d metadata=%d Ready=%d; source unchanged", result.Network.DHCPACKs, result.Network.MetadataRequests, result.Fabric.Ready)
}

func TestAzureARM64CancelPreservesSource(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_RUNNER") != "1" {
		t.Skip("set POUF_TEST_MSVM_RUNNER=1 with firmware and image")
	}
	firmware, image := os.Getenv("POUF_TEST_MSVM_ARM64"), os.Getenv("POUF_TEST_MSVM_LINUX_IMAGE")
	if firmware == "" || image == "" {
		t.Fatal("firmware and image paths required")
	}
	deadline, stop := context.WithTimeout(context.Background(), 90*time.Second)
	defer stop()
	ctx, cancel := context.WithCancel(deadline)
	defer cancel()
	root := t.TempDir()
	result, err := Run(ctx, Config{Image: image, Firmware: firmware, TempRoot: root, ExpectSerial: "POUF_NEVER_EMITTED_MARKER", Serial: cancelOnKernel{cancel: cancel}})
	if !errors.Is(err, context.Canceled) || !result.SourceUnchanged || result.SerialMatched {
		t.Fatalf("cancelled boot: %+v: %v", result, err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatalf("temporary files remain: %v %v", entries, err)
	}
}

func TestAzureARM64CancelProvisioning(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_RUNNER") != "1" {
		t.Skip("set POUF_TEST_MSVM_RUNNER=1 with firmware and image")
	}
	firmware, image := os.Getenv("POUF_TEST_MSVM_ARM64"), os.Getenv("POUF_TEST_MSVM_LINUX_IMAGE")
	if firmware == "" || image == "" {
		t.Fatal("firmware and image paths required")
	}
	deadline, stop := context.WithTimeout(context.Background(), 90*time.Second)
	defer stop()
	ctx, cancel := context.WithCancel(deadline)
	defer cancel()
	root := t.TempDir()
	result, err := Run(ctx, Config{Image: image, Firmware: firmware, TempRoot: root, VerifyProvisioning: true, Serial: cancelOnKernel{cancel: cancel}})
	if !errors.Is(err, context.Canceled) || !result.SourceUnchanged || result.Provisioning == nil || result.Provisioning.Verified || result.Provisioning.Error == "" {
		t.Fatalf("cancelled provisioning: %+v: %v", result, err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatalf("temporary files remain: %v %v", entries, err)
	}
}

func TestSerialAssertionStartsAfterAllInput(t *testing.T) {
	marker := serialAssertion{marker: "ready"}
	for _, b := range []byte("readyrea") {
		if marker.observe(b, false) {
			t.Fatal("matched output before input")
		}
	}
	for _, b := range []byte("dy") {
		if marker.observe(b, true) {
			t.Fatal("matched across input boundary")
		}
	}
	matched := false
	for _, b := range []byte(" ready") {
		matched = marker.observe(b, true) || matched
	}
	if !matched {
		t.Fatal("response after input did not match")
	}
}

func TestSerialAssertionOverlappingMarkers(t *testing.T) {
	for _, tt := range []struct{ marker, output string }{
		{"aabaa", "aaabaabaaabaabaa"},
		{"abab", "abababab"},
		{"\x00\xff\x00", "\x00\xff\x00\xff\x00"},
		{strings.Repeat("a", 4095) + "b", strings.Repeat("a", 8192) + "b"},
		{"", "anything"},
	} {
		matcher := serialAssertion{marker: tt.marker}
		for i, b := range []byte(tt.output) {
			got := matcher.observe(b, true)
			want := tt.marker != "" && strings.HasSuffix(tt.output[:i+1], tt.marker)
			if got != want {
				t.Fatalf("marker length %d at byte %d: got %t want %t", len(tt.marker), i, got, want)
			}
		}
	}
}

func TestMSVMRejectsMemoryOutsideSupportedRange(t *testing.T) {
	for _, memory := range []int{127, 3073} {
		_, err := Run(context.Background(), Config{Image: "unused", Firmware: "unused", ExpectSerial: "ready", MemoryMiB: memory})
		if err == nil || !strings.Contains(err.Error(), "128 and 3072") {
			t.Fatalf("memory %d: %v", memory, err)
		}
	}
}

func TestMSVMRejectsUnsupportedCPUCount(t *testing.T) {
	for _, cpus := range []int{-1, 9} {
		_, err := Run(context.Background(), Config{Image: "unused", Firmware: "unused", ExpectSerial: "ready", CPUs: cpus})
		if err == nil || !strings.Contains(err.Error(), "between 1 and 8") {
			t.Fatalf("CPUs %d: %v", cpus, err)
		}
	}
}

func TestMSVMReleasedFirmwareRequiresCompatibility(t *testing.T) {
	firmware := os.Getenv("POUF_TEST_MSVM_RELEASE_FIRMWARE")
	if firmware == "" {
		t.Skip("set POUF_TEST_MSVM_RELEASE_FIRMWARE to the pinned released image")
	}
	disk := filepath.Join(t.TempDir(), "disk.raw")
	if err := os.WriteFile(disk, make([]byte, 4096), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := Run(context.Background(), Config{Image: disk, Firmware: firmware, ExpectSerial: "ready"})
	if err == nil || !strings.Contains(err.Error(), "requires -released-firmware-compat") || result.FirmwareSHA256 != synic.ReleasedMSVMARM64SHA256 {
		t.Fatalf("released firmware without compatibility: result=%+v err=%v", result, err)
	}
}

func TestAzureARM64UbuntuResourceDisk(t *testing.T) {
	firmware := os.Getenv("POUF_TEST_MSVM_ARM64")
	image := os.Getenv("POUF_TEST_MSVM_UBUNTU_IMAGE")
	if os.Getenv("POUF_TEST_MSVM_RUNNER") != "1" || firmware == "" || image == "" {
		t.Skip("set POUF_TEST_MSVM_RUNNER, POUF_TEST_MSVM_ARM64 and POUF_TEST_MSVM_UBUNTU_IMAGE")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	command := `root=$(findmnt -n -o SOURCE /); disk=$(lsblk -no PKNAME "$root"); test "$(readlink -f /dev/disk/azure/os)" = "/dev/$disk" && resource=$(readlink -f /dev/disk/azure/resource) && test -b "$resource" && test "$resource" != "/dev/$disk" && test "$(sudo blockdev --getsize64 "$resource")" = 268435456 && partition=$(readlink -f /dev/disk/azure/resource-part1) && test -b "$partition" && test "$(findmnt -n -o SOURCE /mnt)" = "$partition" && test "$(findmnt -n -o FSTYPE /mnt)" = ext4 && sudo python3 -c 'import os; p="/mnt/pouf-resource-check"; data=b"pouf-resource-test"*4096; f=open(p,"wb"); f.write(data); f.flush(); os.fsync(f.fileno()); f.close(); assert open(p,"rb").read()==data' && sudo fstrim -v /mnt && sudo python3 -c 'import os; p="/mnt/pouf-resource-check"; assert open(p,"rb").read()==b"pouf-resource-test"*4096; os.unlink(p)'`
	result, err := Run(ctx, Config{Image: image, Firmware: firmware, TempRoot: t.TempDir(), MemoryMiB: 1024, ResourceDiskMiB: 256, VerifyProvisioning: true, AssertCommands: []string{command}})
	if err != nil || !result.SourceUnchanged || result.ResourceDiskIO == nil || result.ResourceDiskIO.Writes == 0 || result.ResourceDiskIO.Syncs == 0 || result.ResourceDiskIO.Discards == 0 || result.ResourceDiskIO.BytesDiscarded == 0 || result.Provisioning == nil || !result.Provisioning.Verified {
		if result.Provisioning != nil {
			t.Logf("provisioning diagnostics: %s", result.Provisioning.Diagnostics)
		}
		t.Fatalf("resource disk: %+v: %v", result, err)
	}
}

func TestAzureARM64UbuntuRootDiscard(t *testing.T) {
	firmware := os.Getenv("POUF_TEST_MSVM_ARM64")
	image := os.Getenv("POUF_TEST_MSVM_UBUNTU_IMAGE")
	if os.Getenv("POUF_TEST_MSVM_RUNNER") != "1" || firmware == "" || image == "" {
		t.Skip("set POUF_TEST_MSVM_RUNNER, POUF_TEST_MSVM_ARM64 and POUF_TEST_MSVM_UBUNTU_IMAGE")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	command := `sudo python3 -c 'import os; p="/var/tmp/pouf-root-trim-check"; data=b"pouf-root-test"*4096; f=open(p,"wb"); f.write(data); f.flush(); os.fsync(f.fileno()); f.close()' && sudo fstrim --offset 1G --length 128M / && sudo python3 -c 'import os; p="/var/tmp/pouf-root-trim-check"; assert open(p,"rb").read()==b"pouf-root-test"*4096; os.unlink(p)'`
	result, err := Run(ctx, Config{Image: image, Firmware: firmware, TempRoot: t.TempDir(), MemoryMiB: 1024, VerifyProvisioning: true, AssertCommands: []string{command}})
	if err != nil || !result.SourceUnchanged || result.DiskIO.Discards == 0 || result.DiskIO.BytesDiscarded == 0 || result.Provisioning == nil || !result.Provisioning.Verified {
		if result.Provisioning != nil {
			t.Logf("provisioning diagnostics: %s", result.Provisioning.Diagnostics)
		}
		t.Fatalf("root discard: %+v: %v", result, err)
	}
}

func TestNetBSDVMBusDiagnosticRequiresAllEvidence(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  int
	}{
		{"NetBSD 11.1\nVMBS (MSFT1000) at acpi0 not configured\nboot device: <unknown>\n", 1},
		{"NetBSD 11.1\nVMBS (MSFT1000) at acpi0 not configured\nboot device: sd0\n", 0},
		{"NetBSD 11.1\nboot device: <unknown>\n", 0},
		{"VMBS (MSFT1000) at acpi0 not configured\nboot device: <unknown>\n", 0},
		{"NetBSD 11.1\nVMBS (MSFT1000) at acpi0 not configured\nboot device: <unknown>\nboot device: <unknown>", 1},
	} {
		d := newNetBSDVMBusDiagnostic()
		got := 0
		for i := range tc.input {
			if d.observe(tc.input[i]) {
				got++
			}
		}
		if got != tc.want {
			t.Errorf("diagnostic for %q: got %d want %d", tc.input, got, tc.want)
		}
	}
}

// A failed device teardown must not leave the private disk copy behind: guest
// memory and the machine are retained, but disks still close and the private
// directory is removed while every error is still reported.
func TestReleaseRunResourcesAfterTeardownFailure(t *testing.T) {
	for _, tc := range []struct {
		name           string
		devicesStopped bool
		machineErr     error
		wantMachine    bool
		wantRAM        bool
	}{
		{name: "devices_running", devicesStopped: false},
		{name: "machine_close_failed", devicesStopped: true, machineErr: errors.New("vCPU still active"), wantMachine: true},
		{name: "clean", devicesStopped: true, wantMachine: true, wantRAM: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			copyPath := filepath.Join(dir, "disk", "root.raw")
			if err := os.MkdirAll(filepath.Dir(copyPath), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(copyPath, []byte("private copy"), 0o600); err != nil {
				t.Fatal(err)
			}
			var machineClosed, ramReleased, diskClosed bool
			diskErr := errors.New("disposable disk is still leased")
			err := releaseRunResources(dir, tc.devicesStopped,
				func() error { machineClosed = true; return tc.machineErr },
				func() error { ramReleased = true; return nil },
				[]namedCloser{{"disk", func() error { diskClosed = true; return diskErr }}})
			if machineClosed != tc.wantMachine || ramReleased != tc.wantRAM || !diskClosed {
				t.Fatalf("machine=%v ram=%v disk=%v", machineClosed, ramReleased, diskClosed)
			}
			if !errors.Is(err, diskErr) || (tc.machineErr != nil && !errors.Is(err, tc.machineErr)) {
				t.Fatalf("errors not reported: %v", err)
			}
			if !tc.devicesStopped && err == nil {
				t.Fatal("retained resources not reported")
			}
			if _, statErr := os.Stat(dir); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("private directory survived cleanup: %v", statErr)
			}
		})
	}
}
