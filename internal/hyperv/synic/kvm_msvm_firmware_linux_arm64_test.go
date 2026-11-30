// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"pouf/internal/hyperv/storvsp"
	"pouf/internal/hyperv/vmbus"
	diskimage "pouf/internal/image"
)

type msvmNetworkProbe interface {
	Devices() []vmbus.AdapterDevice
	DHCPAcknowledged() bool
	MetadataRequested() bool
	MetadataEvidence() string
	AzureMetadataSucceeded() bool
	AzureGoalStateRequested() bool
	AzureReadyReported() bool
	AuthenticatedSSH() bool
	SSHHostFingerprint() string
	OpticalReads() uint64
	Close() error
}

// The opt-in networking integration fixture registers this hook separately so
// the ordinary Bazel SynIC tests do not pull in the userspace network stack.
var newMSVMNetworkProbe func(*testing.T) msvmNetworkProbe

func msvmAzureCloudInitFinished(console []byte) bool {
	for _, line := range bytes.Split(console, []byte{'\n'}) {
		if bytes.Contains(line, []byte("Cloud-init v")) && bytes.Contains(line, []byte(" finished at ")) && bytes.Contains(line, []byte("DataSourceAzure")) {
			return true
		}
	}
	return false
}

func TestMSVMAzureCloudInitFinishedEvidence(t *testing.T) {
	cases := []struct {
		text string
		want bool
	}{
		{"Cloud-init v. 22.4 finished at now. Datasource DataSourceAzure [seed=/dev/sr0]", true},
		{"DataSourceAzure failed\nCloud-init v. 22.4 finished at now. Datasource DataSourceNone", false},
		{"Cloud-init v. 22.4 started at now. Datasource DataSourceAzure", false},
	}
	for _, tc := range cases {
		if got := msvmAzureCloudInitFinished([]byte(tc.text)); got != tc.want {
			t.Fatalf("%q: got %v, want %v", tc.text, got, tc.want)
		}
	}
}

// This opt-in probe intentionally supplies no platform config and verifies
// that real firmware reaches its explicit missing-config diagnostic. It does
// not claim UEFI initialization, a disk boot, or a complete firmware device.
func TestKVMMSVMARM64EarlyFirmware(t *testing.T) {
	path := os.Getenv("POUF_TEST_MSVM_ARM64")
	if path == "" {
		t.Skip("set POUF_TEST_MSVM_ARM64 to an ARM64 MSVM.fd image")
	}
	if os.Getenv("POUF_TEST_MSVM_ARM64_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKVMMSVMARM64EarlyFirmware$", "-test.v")
		cmd.Env = append(os.Environ(), "POUF_TEST_MSVM_ARM64_CHILD=1")
		output, err := cmd.CombinedOutput()
		if ctx.Err() != nil || err != nil {
			t.Fatalf("firmware child: %v %v\n%s", ctx.Err(), err, output)
		}
		t.Logf("%s", output)
		return
	}
	image, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(image) != MSVMARM64ImageSize {
		t.Fatalf("firmware image size %d, want %d", len(image), MSVMARM64ImageSize)
	}
	ram := testMappedRAM(t, 64<<20)
	m, err := NewKVMARM64Machine(context.Background(), KVMARM64MachineConfig{
		RAM: []KVMRAMRegion{{GPA: 0, Data: ram}}, VPs: 1, Distributor: 0xffff0000, Redistributor: 0xefff0000,
		SynICVector: 0x51, SynICPPI: 18, Interrupt: func(tid int) error { return syscall.Tgkill(syscall.Getpid(), tid, syscall.SIGURG) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := m.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := m.LoadMSVMARM64Firmware(image[:len(image)-1], nil); !errors.Is(err, ErrConfig) {
		t.Fatalf("short firmware accepted: %v", err)
	}
	if err := m.LoadMSVMARM64Firmware(image, make([]byte, msvmARM64MaxConfig+1)); !errors.Is(err, ErrConfig) {
		t.Fatalf("oversized config accepted: %v", err)
	}
	if err := m.LoadMSVMARM64Firmware(image, nil); err != nil {
		t.Fatal(err)
	}
	_, run, err := m.VCPUAccess(0)
	if err != nil {
		t.Fatal(err)
	}
	var command, diagnostics uint32
	for exits := 0; exits < 1000; exits++ {
		if err := m.VCPUs[0].Run(context.Background(), m.Quiescer); err != nil {
			if errors.Is(err, syscall.EINTR) || errors.Is(err, ErrVPKicked) {
				continue
			}
			t.Fatalf("firmware run: %v", err)
		}
		reason := binary.LittleEndian.Uint32(run[8:])
		if reason != 6 {
			t.Fatalf("unexpected firmware exit reason=%d function=%#x", reason, binary.LittleEndian.Uint64(run[32:]))
		}
		addr := binary.LittleEndian.Uint64(run[32:])
		size := binary.LittleEndian.Uint32(run[48:])
		write := run[52] != 0
		if size != 4 || !write {
			t.Fatalf("unexpected firmware MMIO addr=%#x size=%d write=%t", addr, size, write)
		}
		value := binary.LittleEndian.Uint32(run[40:])
		switch addr {
		case 0xeffed000:
			command = value
		case 0xeffed004:
			switch command {
			case 0x2b:
				diagnostics = value
			case 0x2c:
				if diagnostics == 0 {
					t.Fatal("firmware did not publish diagnostics")
				}
				data := make([]byte, 8192)
				if err := m.Memory.Read(uint64(diagnostics), data); err != nil {
					t.Fatal(err)
				}
				if bytes.Contains(data, []byte("Missing required structures")) {
					if !bytes.Contains(data, []byte("PlatformPei.efi")) {
						t.Fatal("missing platform initialization evidence")
					}
					t.Log("firmware entered PlatformPei and reported the intentionally missing configuration")
					return
				}
			default:
				t.Fatalf("unsupported firmware command %#x", command)
			}
		default:
			t.Fatalf("unexpected firmware MMIO address %#x", addr)
		}
	}
	t.Fatal("firmware did not report the expected missing configuration")
}

func TestKVMMSVMARM64FirmwareRejectsInvalidInput(t *testing.T) {
	if err := (*KVMARM64Machine)(nil).LoadMSVMARM64Firmware(nil, nil); !errors.Is(err, ErrConfig) {
		t.Fatalf("nil machine: %v", err)
	}
	m := &KVMARM64Machine{}
	if err := m.LoadMSVMARM64Firmware(nil, nil); !errors.Is(err, ErrConfig) {
		t.Fatalf("empty machine: %v", err)
	}
}

// This probe runs firmware through event reporting with no boot disk attached.
func TestKVMMSVMARM64ConfiguredFirmware(t *testing.T) {
	path := os.Getenv("POUF_TEST_MSVM_ARM64")
	if path == "" {
		t.Skip("set POUF_TEST_MSVM_ARM64 to an ARM64 MSVM.fd image")
	}
	if os.Getenv("POUF_TEST_MSVM_CONFIG_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKVMMSVMARM64ConfiguredFirmware$", "-test.v")
		cmd.Env = append(os.Environ(), "POUF_TEST_MSVM_CONFIG_CHILD=1")
		output, err := cmd.CombinedOutput()
		if ctx.Err() != nil || err != nil {
			t.Fatalf("configured firmware child: %v %v\n%s", ctx.Err(), err, output)
		}
		t.Logf("%s", output)
		return
	}
	image, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	legacy := os.Getenv("POUF_TEST_MSVM_LEGACY_PROBE") == "1"
	bootProbe := os.Getenv("POUF_TEST_MSVM_BOOT_PROBE") == "1"
	linuxProbe := os.Getenv("POUF_TEST_MSVM_LINUX_PROBE") == "1"
	serialProbe := os.Getenv("POUF_TEST_MSVM_SERIAL_PROBE") == "1"
	stepProbe := os.Getenv("POUF_TEST_MSVM_SINGLE_STEP") == "1"
	hwProbe := os.Getenv("POUF_TEST_MSVM_HW_BREAKPOINTS") == "1"
	legacySMCCC := os.Getenv("POUF_TEST_MSVM_LEGACY_SMCCC") == "1"
	standardSMCCC := os.Getenv("POUF_TEST_MSVM_STANDARD_SMCCC") == "1"
	networkProbe := os.Getenv("POUF_TEST_MSVM_NETWORK_PROBE") == "1"
	metadataProbe := os.Getenv("POUF_TEST_MSVM_NETWORK_METADATA_PROBE") == "1"
	azureIMDSProbe := os.Getenv("POUF_TEST_MSVM_AZURE_IMDS_PROBE") == "1"
	azureFabricProbe := os.Getenv("POUF_TEST_MSVM_AZURE_FABRIC_PROBE") == "1"
	azureReadyProbe := os.Getenv("POUF_TEST_MSVM_AZURE_READY_PROBE") == "1"
	azureOVFProbe := os.Getenv("POUF_TEST_MSVM_AZURE_OVF_PROBE") == "1"
	azureOVFReadProbe := os.Getenv("POUF_TEST_MSVM_AZURE_OVF_READ_PROBE") == "1"
	azureProvisionProbe := os.Getenv("POUF_TEST_MSVM_AZURE_PROVISION_PROBE") == "1"
	azureSSHProbe := os.Getenv("POUF_TEST_MSVM_AZURE_SSH_PROBE") == "1"
	requireDiskWrite := os.Getenv("POUF_TEST_MSVM_REQUIRE_DISK_WRITE") == "1"
	rawCopyProbe := os.Getenv("POUF_TEST_MSVM_RAW_COPY_PROBE") == "1"
	if (bootProbe || linuxProbe || stepProbe || hwProbe) && !legacy || bootProbe && linuxProbe || serialProbe && !linuxProbe || stepProbe && (bootProbe || linuxProbe || hwProbe) || hwProbe && !linuxProbe || (metadataProbe || azureIMDSProbe || azureFabricProbe || azureReadyProbe || azureOVFProbe || requireDiskWrite) && !networkProbe || rawCopyProbe && !linuxProbe || (azureOVFReadProbe || azureProvisionProbe) && !azureOVFProbe || azureSSHProbe && !azureProvisionProbe {
		t.Fatal("invalid firmware probe configuration")
	}
	if hwProbe && fmt.Sprintf("%x", sha256.Sum256(image)) != "8f5ec953388c3c28c7192f0e62b4bb833033805317e16cb5399dabfde7ebffe3" {
		t.Fatal("hardware breakpoint experiment requires the exact traced MSVM firmware image")
	}
	if legacySMCCC && (!legacy || stepProbe || hwProbe) {
		t.Fatal("invalid legacy SMCCC probe")
	}
	if standardSMCCC && (!legacy || legacySMCCC || stepProbe || hwProbe) {
		t.Fatal("invalid standard SMCCC probe")
	}
	if standardSMCCC && !networkProbe {
		t.Fatal("standard SMCCC frontend probe requires networking")
	}
	if legacySMCCC && os.Getenv("POUF_TEST_MSVM_SMCCC_SOURCE_FIRMWARE") != "1" && instrumentMSVMSMCCCProbe(image) == 0 {
		t.Fatal("firmware image has no legacy HVC instructions")
	}
	if legacy && !stepProbe && !hwProbe && !legacySMCCC && !standardSMCCC && instrumentMSVMLegacyProbe(image) == 0 {
		t.Fatal("firmware image has no legacy HVC instructions")
	}
	ramSize := 64 << 20
	if linuxProbe {
		ramSize = 768 << 20
	}
	ram := testMappedRAM(t, ramSize)
	vector := uint8(0x51)
	if legacy {
		vector = 0x12
	}
	m, err := NewKVMARM64Machine(context.Background(), KVMARM64MachineConfig{RAM: []KVMRAMRegion{{GPA: 0, Data: ram}}, VPs: 1, Distributor: 0xffff0000, Redistributor: 0xefff0000, SynICVector: vector, SynICPPI: 18, VirtualTimerPPI: 20, PhysicalTimerPPI: 19, Interrupt: func(tid int) error { return syscall.Tgkill(syscall.Getpid(), tid, syscall.SIGURG) }})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := m.Close(); err != nil {
			t.Error(err)
		}
	}()
	if legacySMCCC {
		for _, function := range []uint32{0x50, 0x51, 0x10050, 0x10051, 0x5c, 0x5d, 0x1005d} {
			if err := machineSMCCCFilter(m.vmFD, function); err != nil {
				t.Fatal(err)
			}
		}
	}
	mpidr, err := machineGetMPIDR(m.vcpuFDs[0])
	if err != nil {
		t.Fatal(err)
	}
	madt, err := BuildMSVMARM64MADT(MSVMARM64ACPITopology{Distributor: m.distributor, Redistributor: m.redistributor, MPIDRs: []uint64{mpidr}})
	if err != nil {
		t.Fatal(err)
	}
	config := MSVMARM64Config{BIOSGUID: [16]byte{1}, LowMMIO: MSVMARM64MMIORange{Base: 0xc0000000, Size: 0x40000000}, Serial: true, VMBus: true, ACPITables: [][]byte{madt}}
	if azureOVFProbe {
		id, err := vmbus.ParseGUID("12345678-1234-4234-8234-123456789abc")
		if err != nil {
			t.Fatal(err)
		}
		config.BIOSGUID = [16]byte(id)
		config.SystemSerial = "12345678-1234-4234-8234-123456789abc"
		config.ChassisAssetTag = "7783-7084-3265-9085-8269-3286-77"
	}
	if _, err := rand.Read(config.Entropy[:]); err != nil {
		t.Fatal(err)
	}
	blob, err := m.BuildMSVMARM64Config(config)
	if err != nil {
		t.Fatal(err)
	}
	if !standardSMCCC {
		if err := m.LoadMSVMARM64Firmware(image, blob); err != nil {
			t.Fatal(err)
		}
	}
	fd, run, err := m.VCPUAccess(0)
	if err != nil {
		t.Fatal(err)
	}
	var bridge *msvmLegacyProbe
	var network msvmNetworkProbe
	var eventPump *KVMARM64EventPump
	var frontend *KVMARM64Frontend
	var vmClock *VMClock
	if standardSMCCC {
		vmClock, err = NewVMClock(time.Now)
		if err != nil {
			t.Fatal(err)
		}
		vmClock.Resume()
		defer vmClock.Pause()
	}
	var diskFactory storvsp.BackendFactory
	if rawCopyProbe {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
		info, err := diskimage.Inspect(ctx, os.Getenv("POUF_TEST_MSVM_LINUX_IMAGE"))
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		prepared, err := storvsp.PrepareRawDisk(ctx, info, t.TempDir())
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			if err := prepared.VerifySource(ctx); err != nil {
				t.Errorf("prepared disk source verification: %v", err)
			}
			if err := prepared.Close(); err != nil {
				t.Errorf("close prepared disk: %v", err)
			}
		}()
		diskFactory = prepared.Open
	}
	if legacy {
		var extra []vmbus.AdapterDevice
		if networkProbe {
			if !linuxProbe || newMSVMNetworkProbe == nil {
				t.Fatal("network probe requires the Linux integration fixture")
			}
			network = newMSVMNetworkProbe(t)
			defer network.Close()
			extra = append(extra, network.Devices()...)
		}
		bridge, err = newMSVMLegacyProbe(m, fd, vmClock, diskFactory, extra...)
		if err != nil {
			t.Fatal(err)
		}
		if rawCopyProbe && !networkProbe {
			defer func() {
				if err := bridge.close(); err != nil {
					t.Errorf("close prepared disk channel: %v", err)
				}
			}()
		}
		if networkProbe {
			if !standardSMCCC {
				eventPump, err = NewKVMARM64EventPump(m.VCPUs[0], m.Quiescer, time.Millisecond, bridge.tick)
				if err != nil {
					t.Fatal(err)
				}
			}
			defer func() {
				if frontend != nil && !standardSMCCC {
					if err := frontend.Close(); err != nil {
						t.Errorf("frontend close: %v", err)
					}
				} else if eventPump != nil {
					if err := eventPump.Close(); err != nil {
						t.Errorf("network tick: %v", err)
					}
				}
				if err := bridge.close(); err != nil {
					t.Errorf("network partition reset: %v", err)
				} else if standardSMCCC && bridge.runtime != nil {
					if err := bridge.close(); err != nil {
						t.Errorf("repeat runtime close: %v", err)
					}
					if err := bridge.hyperv.Tick(time.Now()); !errors.Is(err, ErrConfig) {
						t.Errorf("closed runtime tick: %v", err)
					}
				}
			}()
		}
	}
	var console bytes.Buffer
	var serialInputOffset int
	var serialInputSent bool
	var serialLogOffset int
	var uarts [2]*MSVMPL011
	var tx func(byte) error
	var validateHVC func(KVMARM64SMCCCTrap) error
	deviceTime := time.Now
	if vmClock != nil {
		deviceTime = vmClock.Now
	}
	if linuxProbe {
		if !rawCopyProbe {
			file, err := os.Open(os.Getenv("POUF_TEST_MSVM_LINUX_IMAGE"))
			if err != nil {
				t.Fatal(err)
			}
			info, err := file.Stat()
			if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size()%512 != 0 || uint64(info.Size()) > uint64(^uint(0)>>1) {
				file.Close()
				t.Fatalf("invalid raw disk: %v", err)
			}
			disk, err := syscall.Mmap(int(file.Fd()), 0, int(info.Size()), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE)
			file.Close()
			if err != nil {
				t.Fatal(err)
			}
			defer syscall.Munmap(disk)
			bridge.disk.data = disk
		}
		tx = func(b byte) error {
			if console.Len() >= 2<<20 {
				return errors.New("guest console exceeded test limit")
			}
			if err := console.WriteByte(b); err != nil {
				return err
			}
			if (serialProbe || networkProbe) && b == '\n' {
				_, err := os.Stdout.Write(console.Bytes()[serialLogOffset:])
				serialLogOffset = console.Len()
				return err
			}
			return nil
		}
		// This single-vCPU test trusts its supplied image; no concurrent DMA
		// modifies its page tables during validation or dispatch.
		validateHVC, err = NewKVMARM64HVCValidator(fd, m.Memory, func(KVMARM64SMCCCTrap) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
	}
	generationID := [16]byte{1, 2, 3, 4}
	var diagnostics uint64
	var bootStatus uint32
	var bootEvent bool
	diagnosticsCallback := func(gpa uint64) error {
		diagnostics = gpa
		if gpa == 0 {
			return errors.New("firmware did not publish diagnostics")
		}
		data := make([]byte, 8192)
		if err := m.Memory.Read(gpa, data); err != nil {
			return err
		}
		if bytes.Contains(data, []byte("Missing required structures")) {
			return errors.New("firmware rejected required configuration")
		}
		return nil
	}
	eventCallback := func(gpa uint64) error {
		channel, err := ReadMSVMFirmwareEventChannel(m.Memory, gpa)
		if err != nil {
			return err
		}
		for _, event := range channel.Events {
			if status, _, ok := event.BootDeviceStatus(); ok {
				bootStatus = status
				bootEvent = true
			}
		}
		return nil
	}
	var firmware *MSVMFirmwareMMIO
	var peripherals *MSVMARM64Peripherals
	var platform *MSVMARM64Platform
	var mmioBus *KVMARM64MMIOBus
	if linuxProbe {
		platformConfig := MSVMARM64PlatformConfig{GenerationID: generationID,
			GenerationNotify: func() error { return errors.New("unexpected generation ID notification") },
			WatchdogExpired:  func() error { return errors.New("firmware watchdog expired during probe") },
			SerialTransmit:   func(_ uint64, b byte) error { return tx(b) },
			Diagnostics:      diagnosticsCallback, EventLog: eventCallback}
		if standardSMCCC {
			id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
			bridge.runtime, err = NewKVMARM64MSVMRuntime(context.Background(), KVMARM64MSVMRuntimeConfig{Machine: m, Firmware: image, FirmwareConfiguration: blob, Clock: vmClock, HeartbeatInstance: id, Devices: bridge.devices, Authorize: func(KVMARM64SMCCCTrap) error { return nil }, Platform: platformConfig, PollInterval: time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			vmClock.Pause()
			if _, err := bridge.runtime.Step(context.Background()); !errors.Is(err, ErrConfig) {
				t.Fatalf("runtime entered with paused clock: %v", err)
			}
			vmClock.Resume()
			bridge.hyperv, platform, frontend = bridge.runtime.hyperv, bridge.runtime.platform, bridge.runtime.frontend
			bridge.partition = bridge.hyperv.partition
		} else {
			platformConfig.Memory, platformConfig.Now, platformConfig.SerialInterrupt = m.Memory, deviceTime, m.SetSPILevel
			platform, err = NewMSVMARM64VolatilePlatform(platformConfig)
			if err != nil {
				t.Fatal(err)
			}
		}
		firmware, uarts, peripherals = platform.firmware, platform.uarts, platform.Peripherals
		mmioBus = peripherals.MMIOBus()
	} else {
		nvram, err := NewMSVMInMemoryNVRAM(m.Memory)
		if err != nil {
			t.Fatal(err)
		}
		gen, err := NewMSVMGenerationID(m.Memory, generationID, func() error { return errors.New("unexpected generation ID notification") })
		if err != nil {
			t.Fatal(err)
		}
		clock, err := NewMSVMClock(m.Memory, deviceTime)
		if err != nil {
			t.Fatal(err)
		}
		crypto, err := NewMSVMCrypto(m.Memory)
		if err != nil {
			t.Fatal(err)
		}
		watchdog, err := NewMSVMWatchdog(deviceTime, func() error { return errors.New("firmware watchdog expired during probe") })
		if err != nil {
			t.Fatal(err)
		}
		firmware, err = NewMSVMFirmwareMMIO(nvram, gen, clock, crypto, watchdog, diagnosticsCallback, eventCallback)
		if err != nil {
			t.Fatal(err)
		}
		mmioBus, err = NewKVMARM64MMIOBus([]KVMARM64MMIORegion{{Base: MSVMFirmwareMMIOBase, Size: 8, Access: firmware.Access}})
		if err != nil {
			t.Fatal(err)
		}
	}
	var command, genLow uint32
	var requests, randomRequests int
	var gotGenerationID, gotClock bool
	var hardwareBreakpointHits uint64
	assertMADTInstalled := func() {
		t.Helper()
		data := make([]byte, 4<<20)
		if diagnostics == 0 {
			t.Fatal("missing firmware diagnostics")
		}
		if err := m.Memory.Read(diagnostics, data); err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(data, []byte("Installing VMM-provided ACPI table: APIC")) {
			t.Fatal("firmware did not report installing the MADT")
		}
	}
	maxExits := 1000000
	if stepProbe {
		maxExits = 10000000
	}
	networkReady := func() bool {
		if !networkProbe || !network.DHCPAcknowledged() || metadataProbe && !network.MetadataRequested() || requireDiskWrite && bridge.disk.writes == 0 {
			return false
		}
		if rawCopyProbe && (bridge.disk.writes == 0 || bridge.disk.opens < 2 || bridge.disk.closes < 1) {
			return false
		}
		if azureIMDSProbe && (!network.AzureMetadataSucceeded() || !bytes.Contains(console.Bytes(), []byte("POUF_AZURE_IMDS_OK"))) {
			return false
		}
		if azureReadyProbe && (!network.AzureReadyReported() || !bytes.Contains(console.Bytes(), []byte("POUF_AZURE_READY_OK"))) {
			return false
		}
		if azureOVFProbe && (network.OpticalReads() == 0 || !bytes.Contains(console.Bytes(), []byte("[sr0]"))) {
			return false
		}
		if azureOVFReadProbe && !bytes.Contains(console.Bytes(), []byte("POUF_AZURE_OVF_OK")) {
			return false
		}
		if azureProvisionProbe && (!network.AzureReadyReported() || !network.AzureMetadataSucceeded() || !bytes.Contains(console.Bytes(), []byte("POUF_AZURE_CLOUD_INIT_OK")) || !msvmAzureCloudInitFinished(console.Bytes())) {
			return false
		}
		if azureSSHProbe && !network.AuthenticatedSSH() {
			return false
		}
		return !azureFabricProbe || network.AzureGoalStateRequested() && bytes.Contains(console.Bytes(), []byte("POUF_AZURE_FABRIC_OK"))
	}
	for exits := 0; exits < maxExits; exits++ {
		if networkReady() {
			if standardSMCCC {
				if bridge.standardSMCCC == 0 {
					t.Fatal("missing standard SMCCC activity")
				}
				snapshot, err := bridge.runtime.Snapshot()
				if err != nil || !snapshot.Bus.Connected || snapshot.Bus.OpenChannels < 2 {
					t.Fatalf("runtime VMBus state: %+v %v", snapshot.Bus, err)
				}
				t.Logf("forwarded %d standard SMCCC calls without debug breakpoints", bridge.standardSMCCC)
			}
			if legacySMCCC {
				if bridge.forwarded == 0 || bridge.contacts == 0 || bridge.offers == 0 {
					t.Fatal("missing forwarded firmware hypercall activity")
				}
				t.Logf("forwarded %d legacy firmware calls through HVC #0 without debug breakpoints", bridge.forwarded)
			}
			if hwProbe && hardwareBreakpointHits != 1<<len(msvmExperimentalHVCAddresses)-1 {
				t.Fatalf("firmware did not exercise all traced breakpoints: %#x", hardwareBreakpointHits)
			}
			t.Logf("isolated network sent DHCP acknowledgement; metadata evidence: %s; Azure IMDS success=%v; goal state=%v; Ready=%v; SSH=%v; SSH host key=%s; disk writes=%d; disk opens=%d; disk closes=%d; optical reads=%d", network.MetadataEvidence(), network.AzureMetadataSucceeded(), network.AzureGoalStateRequested(), network.AzureReadyReported(), network.AuthenticatedSSH(), network.SSHHostFingerprint(), bridge.disk.writes, bridge.disk.opens, bridge.disk.closes, network.OpticalReads())
			return
		}
		if stepProbe {
			var pc, pstate uint64
			if err := kvmARM64CoreReg(fd, 256, &pc, false); err != nil {
				t.Fatal(err)
			}
			var opcode [4]byte
			if err := m.Memory.Read(pc, opcode[:]); err != nil {
				t.Fatalf("single-step firmware PC %#x: %v", pc, err)
			}
			if binary.LittleEndian.Uint32(opcode[:]) == 0xd4000022 {
				if err := kvmARM64CoreReg(fd, 264, &pstate, false); err != nil {
					t.Fatal(err)
				}
				if err := bridge.handleAt(pc, pstate, 0xd4000022); err != nil {
					t.Fatalf("unmodified firmware hypercall: %v", err)
				}
				var afterPC uint64
				if err := kvmARM64CoreReg(fd, 256, &afterPC, false); err != nil || afterPC != pc+4 {
					t.Fatalf("legacy hypercall PC: %#x %v", afterPC, err)
				}
				if err := m.Memory.Read(pc, opcode[:]); err != nil || binary.LittleEndian.Uint32(opcode[:]) != 0xd4000022 {
					t.Fatalf("legacy hypercall instruction changed: %x %v", opcode, err)
				}
				t.Logf("handled first unmodified firmware HVC #1 at %#x after %d exits", pc, exits)
				return
			}
		}
		var step KVMARM64Step
		if standardSMCCC {
			step, err = bridge.runtime.Step(context.Background())
			if err != nil {
				t.Fatalf("frontend step: %v\n%s", err, console.Bytes())
			}
			if step.Kind == KVMARM64StepPolled {
				continue
			}
		} else if networkProbe {
			exit, err := eventPump.RunOnce(context.Background())
			if err != nil {
				t.Fatalf("firmware event pump: %v", err)
			}
			if !exit {
				continue
			}
		} else if err := m.VCPUs[0].Run(context.Background(), m.Quiescer); err != nil {
			if errors.Is(err, syscall.EINTR) || errors.Is(err, ErrVPKicked) {
				continue
			}
			t.Fatalf("firmware run: %v", err)
		}
		reason := binary.LittleEndian.Uint32(run[8:])
		if reason == 4 && stepProbe {
			if ec := binary.LittleEndian.Uint32(run[32:]) >> 26; ec != 0x32 && ec != 0x33 {
				t.Fatalf("unexpected firmware single-step class %#x", ec)
			}
			continue
		}
		if reason == 4 && hwProbe {
			if ec := binary.LittleEndian.Uint32(run[32:]) >> 26; ec != 0x30 && ec != 0x31 {
				t.Fatalf("unexpected firmware hardware breakpoint class %#x", ec)
			}
			var pc, pstate uint64
			if err := kvmARM64CoreReg(fd, 256, &pc, false); err != nil {
				t.Fatal(err)
			}
			if err := kvmARM64CoreReg(fd, 264, &pstate, false); err != nil {
				t.Fatal(err)
			}
			known := false
			for i, address := range msvmExperimentalHVCAddresses {
				if pc == address {
					known = true
					hardwareBreakpointHits |= 1 << i
				}
			}
			if !known {
				t.Fatalf("unrecognized firmware hardware breakpoint PC %#x", pc)
			}
			if err := bridge.handleAt(pc, pstate, 0xd4000022); err != nil {
				t.Fatalf("unmodified firmware hypercall: %v", err)
			}
			continue
		}
		if reason == 4 && bridge != nil {
			if err := bridge.handle(run); err != nil {
				t.Fatalf("legacy bridge: %v", err)
			}
			continue
		}
		if reason == 3 && linuxProbe {
			if standardSMCCC {
				if step.Kind != KVMARM64StepHandled {
					t.Fatal("unhandled standard hypercall")
				}
				bridge.standardSMCCC++
				continue
			}
			function := binary.LittleEndian.Uint64(run[32:])
			if legacySMCCC && function != ARM64SMCCCFunction && function != uint64(ARM64SMCCCVendorHypervisorUID) {
				if err := bridge.handleForwarded(run); err != nil {
					t.Fatalf("forwarded legacy HVC %#x: %v\n%s", function, err, console.Bytes())
				}
				continue
			}
			hypercallErr := HandleKVMARM64SMCCC(fd, run, bridge.partition, 1, 0, validateHVC)
			if err := hypercallErr; err != nil {
				t.Fatalf("guest SMCCC: %v\n%s", err, console.Bytes())
			}
			if err := bridge.tick(); err != nil {
				t.Fatalf("guest SynIC tick: %v", err)
			}
			continue
		}
		if reason != 6 {
			t.Fatalf("unexpected firmware exit reason=%d function=%#x", reason, binary.LittleEndian.Uint64(run[32:]))
		}
		addr, size, write := binary.LittleEndian.Uint64(run[32:]), binary.LittleEndian.Uint32(run[48:]), run[52] != 0
		if standardSMCCC && step.Kind != KVMARM64StepHandled {
			t.Fatalf("unhandled MMIO at %#x", addr)
		}
		if linuxProbe && addr >= MSVMPL011SecondBase && addr < MSVMPL011ConsoleBase+4096 {
			if !standardSMCCC {
				if handled, err := mmioBus.Dispatch(run); err != nil || !handled {
					t.Fatalf("guest serial: %v\n%s", err, console.Bytes())
				}
			}
			if bytes.Contains(console.Bytes(), []byte("Kernel panic")) {
				t.Fatalf("guest kernel panic:\n%s", console.Bytes())
			}
			if serialProbe && !serialInputSent && bytes.Contains(console.Bytes(), []byte(" login:")) {
				const input = "pouf_uart_rx"
				serialInputOffset = console.Len()
				serialInputSent = true
				if n, err := platform.ReceiveSerial(MSVMPL011ConsoleBase, []byte(input)); err != nil || n != len(input) {
					t.Fatalf("serial input: %d %v", n, err)
				}
				// Drive the receive timeout while the vCPU is stopped, including
				// the case where the FIFO is below the interrupt threshold.
				if deadline, armed := uarts[1].Deadline(); armed {
					if delay := time.Until(deadline); delay > 0 {
						if delay > time.Second {
							t.Fatalf("unreasonable serial timeout %v", delay)
						}
						time.Sleep(delay)
					}
					if err := uarts[1].Poll(); err != nil {
						t.Fatalf("serial receive timeout: %v", err)
					}
				}
			}
			if serialProbe && serialInputSent && bytes.Contains(console.Bytes()[serialInputOffset:], []byte("pouf_uart_rx")) {
				if hwProbe && hardwareBreakpointHits != 1<<len(msvmExperimentalHVCAddresses)-1 {
					t.Fatalf("firmware did not exercise all traced breakpoints: %#x", hardwareBreakpointHits)
				}
				t.Logf("guest echoed serial input after %d disk reads", bridge.disk.reads)
				return
			}
			if !serialProbe && !networkProbe && bytes.Contains(console.Bytes(), []byte("local-fs.target")) {
				assertMADTInstalled()
				if bridge.disk.reads == 0 || bridge.contacts == 0 || bridge.offers == 0 {
					t.Fatal("missing firmware disk or VMBus activity")
				}
				if hwProbe && hardwareBreakpointHits != 1<<len(msvmExperimentalHVCAddresses)-1 {
					t.Fatalf("firmware did not exercise all traced breakpoints: %#x", hardwareBreakpointHits)
				}
				if rawCopyProbe && (bridge.disk.writes == 0 || bridge.disk.opens < 2 || bridge.disk.closes < 1) {
					t.Fatalf("prepared disk missing guest write or channel reopen: reads=%d writes=%d opens=%d closes=%d", bridge.disk.reads, bridge.disk.writes, bridge.disk.opens, bridge.disk.closes)
				}
				t.Logf("guest reached systemd local-fs.target: disk reads=%d writes=%d opens=%d closes=%d", bridge.disk.reads, bridge.disk.writes, bridge.disk.opens, bridge.disk.closes)
				return
			}
			continue
		}
		if size != 4 {
			t.Fatalf("unexpected MMIO size %d at %#x", size, addr)
		}
		value := binary.LittleEndian.Uint32(run[40:])
		if bootProbe && write && addr == 0xc0001000 && value == 0x51445a37 {
			snapshot := bridge.partition.Snapshot()
			if bridge.contacts < 1 || bridge.offers < 1 || !snapshot.Bus.Connected || snapshot.Bus.OpenChannels < 1 || bridge.disk.reads < 1 {
				t.Fatalf("incomplete handoff: %+v reads=%d", snapshot, bridge.disk.reads)
			}
			assertMADTInstalled()
			t.Logf("instrumented firmware loaded the ARM64 EFI application after %d disk reads", bridge.disk.reads)
			return
		}
		if write && addr == MSVMFirmwareMMIOBase {
			command = value
		}
		if !standardSMCCC {
			if handled, err := mmioBus.Dispatch(run); err != nil || !handled {
				t.Fatalf("firmware MMIO addr=%#x command=%#x value=%#x: %v", addr, command, value, err)
			}
		}
		if !write || addr != MSVMFirmwareMMIOBase+4 {
			continue
		}
		switch command {
		case 0x0e:
			genLow = value
		case 0x0f:
			var got [16]byte
			if err := m.Memory.Read(uint64(value)<<32|uint64(genLow), got[:]); err != nil || got != generationID {
				t.Fatalf("generation ID: %x %v", got, err)
			}
			gotGenerationID = true
		case 0x2b:
			diagnostics = uint64(value)
		case 0x34:
			gotClock = true
		case 0x24:
			requests++
		case 0x26:
			var desc [12]byte
			if err := m.Memory.Read(uint64(value), desc[:]); err != nil || binary.LittleEndian.Uint32(desc[:]) != 5 || binary.LittleEndian.Uint64(desc[4:]) != nvSuccess {
				t.Fatalf("crypto response: %x %v", desc, err)
			}
			randomRequests++
		case 0x30:
			if bootProbe || linuxProbe {
				continue
			}
			if requests < 4 || randomRequests < 2 || !gotGenerationID || !gotClock || diagnostics == 0 || !bootEvent || bootStatus != 0x10006 {
				t.Fatalf("incomplete service sequence: requests=%d random=%d generationID=%v clock=%v diagnostics=%#x bootEvent=%v bootStatus=%#x", requests, randomRequests, gotGenerationID, gotClock, diagnostics, bootEvent, bootStatus)
			}
			if bridge != nil {
				snapshot := bridge.partition.Snapshot()
				if bridge.contacts < 1 || bridge.offers < 1 || !snapshot.Bus.Connected || snapshot.Bus.OpenChannels < 1 || bridge.disk.reads < 1 {
					t.Fatalf("firmware VMBus/storage: contacts=%d offers=%d reads=%d state=%+v", bridge.contacts, bridge.offers, bridge.disk.reads, snapshot)
				}
				t.Logf("firmware negotiated VMBus 3.0 and requested channel offers: %+v disk reads=%d writes=%d", snapshot.Bus, bridge.disk.reads, bridge.disk.writes)
			}
			assertMADTInstalled()
			t.Logf("firmware reported boot status %#x after %d NVRAM and %d random requests", bootStatus, requests, randomRequests)
			return
		}
	}
	t.Fatalf("firmware did not reach the expected service boundary\n%s", console.Bytes())
}
