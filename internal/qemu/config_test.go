// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"runtime"
	"strings"
	"testing"
)

func TestNetworkConfigAndNoneMode(t *testing.T) {
	base := Config{Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1}
	normal, err := base.Normalize()
	if err != nil || normal.Network != "isolated" || normal.Metadata != "ec2" {
		t.Fatalf("default: %+v %v", normal, err)
	}
	none := base
	none.Network = "none"
	none, err = none.Normalize()
	if err != nil || none.Metadata != "none" {
		t.Fatalf("none: %+v %v", none, err)
	}
	args := strings.Join(none.Args("disk.qcow2", ""), " ")
	if !strings.Contains(args, "-nic none") || strings.Contains(args, "-netdev") {
		t.Fatalf("none launched network: %s", args)
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.Network = "bridge" },
		func(c *Config) { c.Network = "none"; c.SSH = true },
		func(c *Config) { c.Network = "none"; c.Metadata = "ec2" },
		func(c *Config) { c.Network = "none"; c.VerifyGuestNetwork = true },
		func(c *Config) { c.Network = "none"; c.NetworkMTU = 1500 },
		func(c *Config) { c.NetworkMTU = 67 },
		func(c *Config) { c.NetworkMTU = 9002 },
		func(c *Config) { c.NetworkMTU = -1 },
		func(c *Config) { c.DiskSizeMiB = -1 },
		func(c *Config) { c.DiskSizeMiB = 1048577 },
		func(c *Config) { c.VerifyGuestNetwork = true; c.VerifyReboot = true },
		func(c *Config) { c.VerifyGuestNetwork = true; c.VerifyReprovisioning = true },
		func(c *Config) { c.Metadata = "unsupported" },
		func(c *Config) { c.SSHPort = -1 },
		func(c *Config) { c.SSHPort = 65536 },
	} {
		cfg := base
		change(&cfg)
		if _, err := cfg.Normalize(); err == nil {
			t.Fatalf("accepted %+v", cfg)
		}
	}
	for _, mtu := range []int{68, 1500, 9000, 9001} {
		cfg := base
		cfg.NetworkMTU = mtu
		got, err := cfg.Normalize()
		if err != nil || got.NetworkMTU != mtu {
			t.Fatalf("network MTU %d: %+v %v", mtu, got, err)
		}
	}
	for _, device := range []string{"gvnic", "gvnic-vfio"} {
		cfg := base
		cfg.Profile, cfg.NetworkDevice, cfg.QEMUBinary, cfg.NetworkMTU = "gce", device, "/tmp/pouf-qemu", 9001
		if _, err := cfg.Normalize(); err == nil {
			t.Fatalf("%s accepted an unsupported MTU", device)
		}
	}
}

func TestProviderHardwareSelection(t *testing.T) {
	base := Config{Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1, QEMUBinary: "/tmp/pouf-qemu", ProviderHardware: true}
	for _, tc := range []struct{ profile, root, nic, rootArg, nicArg string }{
		{"ec2", "nitro-ebs", "ena", "x-pouf-ebs=on", "pouf-ena-experimental"},
		{"gce", "gce-pd", "gvnic", "vendor=Google,product=PersistentDisk", "pouf-gve-experimental"},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			cfg := base
			cfg.Profile = tc.profile
			cfg, err := cfg.Normalize()
			if err != nil || cfg.RootDevice != tc.root || cfg.NetworkDevice != tc.nic {
				t.Fatalf("hardware selection: %+v %v", cfg, err)
			}
			args := strings.Join(cfg.Args("disk.qcow2", ""), " ")
			if !strings.Contains(args, tc.rootArg) || !strings.Contains(args, tc.nicArg) {
				t.Fatalf("provider devices missing: %s", args)
			}
			if _, err := cfg.Normalize(); err != nil {
				t.Fatalf("normalization is not repeatable: %v", err)
			}
			offline := base
			offline.Profile, offline.Network = tc.profile, "none"
			offline, err = offline.Normalize()
			if err != nil || offline.RootDevice != tc.root || offline.NetworkDevice != tc.nic || offline.Metadata != "none" {
				t.Fatalf("offline hardware selection: %+v %v", offline, err)
			}
			args = strings.Join(offline.Args("disk.qcow2", ""), " ")
			if !strings.Contains(args, tc.rootArg) || !strings.Contains(args, "-nic none") || strings.Contains(args, tc.nicArg) || strings.Contains(args, "-netdev") {
				t.Fatalf("offline provider devices: %s", args)
			}
			if _, err := offline.Normalize(); err != nil {
				t.Fatalf("offline normalization is not repeatable: %v", err)
			}
		})
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.Profile = "azure" },
		func(c *Config) { c.Profile = "generic" },
		func(c *Config) { c.Profile = "ec2"; c.QEMUBinary = "" },
		func(c *Config) { c.Profile = "ec2"; c.RootDevice = "virtio" },
		func(c *Config) { c.Profile = "gce"; c.NetworkDevice = "ena" },
	} {
		cfg := base
		change(&cfg)
		if _, err := cfg.Normalize(); err == nil {
			t.Fatalf("accepted incompatible hardware selection: %+v", cfg)
		}
	}
}

func TestGCENVMeVFIOSelection(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("vfio-user endpoint requires Linux")
	}
	cfg, err := (Config{Profile: "gce", ProviderHardware: true, RootDevice: "gce-nvme-vfio", NetworkDevice: "gvnic-vfio", GCEDiskDeviceName: "boot-disk", Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 1024, CPUs: 2, QEMUBinary: "/tmp/qemu"}).Normalize()
	if err != nil || cfg.RootDevice != "gce-nvme-vfio" || cfg.GCEDiskDeviceName != "boot-disk" {
		t.Fatalf("GCE NVMe selection: %+v: %v", cfg, err)
	}
	args := strings.Join(cfg.Args("unused.qcow2", ""), " ")
	if !strings.Contains(args, "gce-nvme-vfio.sock") || !strings.Contains(args, "memory-backend-memfd") || strings.Contains(args, "root-file") {
		t.Fatalf("incorrect independent NVMe launch arguments: %s", args)
	}
	for _, option := range []string{"verify", "allow"} {
		reboot := cfg
		reboot.VerifyReboot = option == "verify"
		reboot.AllowGuestReboot = option == "allow"
		if _, err := reboot.Normalize(); err == nil || !strings.Contains(err.Error(), "does not yet support guest reboot") {
			t.Fatalf("accepted %s reboot with GCE NVMe: %v", option, err)
		}
	}
	coherent := cfg
	coherent.GCENVMeCoherentDMA = true
	coherent.AllowGuestReboot = true
	if _, err := coherent.Normalize(); err != nil {
		t.Fatalf("rejected experimental mediated reboot: %v", err)
	}
	coherentArgs := strings.Join(coherent.Args("unused.qcow2", ""), " ")
	if !strings.Contains(coherentArgs, "gce-nvme-qtest.sock,server=off") || !strings.Contains(coherentArgs, "-qtest-log") || strings.Contains(coherentArgs, "-no-reboot") {
		t.Fatalf("incorrect mediated DMA launch arguments: %s", coherentArgs)
	}
	coherent.RootDevice = "gce-pd"
	if _, err := coherent.Normalize(); err == nil {
		t.Fatal("accepted mediated GCE NVMe DMA with a different root device")
	}
	cfg.Profile = "ec2"
	if _, err := cfg.Normalize(); err == nil {
		t.Fatal("accepted GCE NVMe on EC2")
	}
}

func TestGCEProviderHardwareWithVirtioNetwork(t *testing.T) {
	cfg := Config{Profile: "gce", ProviderHardware: true, NetworkDevice: "virtio", Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1}
	cfg, err := cfg.Normalize()
	if err != nil || cfg.RootDevice != "gce-pd" || cfg.NetworkDevice != "virtio" {
		t.Fatalf("legacy GCE hardware selection: %+v %v", cfg, err)
	}
	args := strings.Join(cfg.Args("disk.qcow2", ""), " ")
	if !strings.Contains(args, "vendor=Google,product=PersistentDisk") || !strings.Contains(args, "virtio-net-pci,netdev=pouf-net") || strings.Contains(args, "pouf-gve-experimental") {
		t.Fatalf("legacy GCE hardware arguments: %s", args)
	}
	if _, err := cfg.Normalize(); err != nil {
		t.Fatalf("normalization is not repeatable: %v", err)
	}
}

func TestOfflineGCEProviderDiskDoesNotRequireGVNICBinary(t *testing.T) {
	cfg := Config{Profile: "gce", ProviderHardware: true, Network: "none", Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1}
	cfg, err := cfg.Normalize()
	if err != nil || cfg.RootDevice != "gce-pd" || cfg.NetworkDevice != "gvnic" || cfg.QEMUBinary != "" {
		t.Fatalf("offline GCE disk selection: %+v %v", cfg, err)
	}
}

func TestProvisioningRequiresEC2AndExistingUser(t *testing.T) {
	base := Config{Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1, VerifyProvisioning: true, SSHUser: "debian"}
	cfg, err := base.Normalize()
	if err != nil || cfg.Profile != "ec2" {
		t.Fatalf("default EC2 profile: %+v %v", cfg, err)
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.SSHUser = "" },
		func(c *Config) { c.Profile = "generic" },
		func(c *Config) { c.Metadata = "none" },
		func(c *Config) { c.Network = "none" },
		func(c *Config) { c.VerifyProvisioning = false },
	} {
		cfg := base
		change(&cfg)
		if _, err := cfg.Normalize(); err == nil {
			t.Fatalf("accepted invalid provisioning config: %+v", cfg)
		}
	}
}

func TestRebootEnablesProvisioningAndGuestReset(t *testing.T) {
	cfg, err := (Config{Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1, VerifyReboot: true, SSHUser: "debian"}).Normalize()
	if err != nil || !cfg.VerifyProvisioning {
		t.Fatalf("reboot did not enable provisioning: %+v %v", cfg, err)
	}
	if strings.Contains(strings.Join(cfg.Args("disk", ""), " "), "-no-reboot") {
		t.Fatal("reboot prevented by QEMU arguments")
	}
	cfg.VerifyReboot = false
	if !strings.Contains(strings.Join(cfg.Args("disk", ""), " "), "-no-reboot") {
		t.Fatal("normal run unexpectedly allowed reboot")
	}
	cfg.AllowGuestReboot = true
	if strings.Contains(strings.Join(cfg.Args("disk", ""), " "), "-no-reboot") {
		t.Fatal("explicitly permitted guest reboot was disabled")
	}
	cfg.AllowGuestReboot = false
	cfg.VerifyReboot = true
	cfg.SSHUser = ""
	if _, err := cfg.Normalize(); err == nil {
		t.Fatal("missing reboot SSH user accepted")
	}
}

func TestRootDeviceSelection(t *testing.T) {
	base := Config{Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1}
	for _, device := range []string{"virtio", "virtio-scsi", "nvme"} {
		cfg := base
		cfg.RootDevice = device
		cfg, err := cfg.Normalize()
		if err != nil {
			t.Fatal(err)
		}
		args := strings.Join(cfg.Args("disk.qcow2", ""), " ")
		devices := map[string]string{"virtio": "virtio-blk-pci,drive=root", "virtio-scsi": "scsi-hd,drive=root,bus=pouf-root-scsi.0,bootindex=0", "nvme": "nvme,drive=root"}
		for name, marker := range devices {
			if strings.Contains(args, marker) != (device == name) {
				t.Fatalf("%s: %s", device, args)
			}
		}
		if device == "virtio-scsi" && !strings.Contains(args, "virtio-scsi-pci,id=pouf-root-scsi") {
			t.Fatalf("missing root controller: %s", args)
		}
	}
	base.RootDevice = "nitro"
	if _, err := base.Normalize(); err == nil {
		t.Fatal("unsupported controller accepted")
	}
}

func TestAzureNVMeIdentitySelection(t *testing.T) {
	base := Config{RootDevice: "azure-nvme", Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1}
	if _, err := base.Normalize(); err == nil {
		t.Fatal("accepted Azure NVMe without Azure profile and explicit QEMU")
	}
	base.Profile = "azure"
	if _, err := base.Normalize(); err == nil {
		t.Fatal("accepted Azure NVMe without explicit QEMU")
	}
	base.QEMUBinary = "/tmp/qemu"
	cfg, err := base.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Join(cfg.Args("disk.qcow2", ""), "|")
	if !strings.Contains(args, "nvme,drive=root,serial=pouf-root,model=MSFT NVMe Accelerator v1.0,bootindex=0") {
		t.Fatalf("missing Azure NVMe model: %s", args)
	}
	base.Profile = "ec2"
	if _, err := base.Normalize(); err == nil {
		t.Fatal("accepted Azure NVMe in EC2 profile")
	}
}

func TestNitroEBSRequiresExplicitEC2QEMU(t *testing.T) {
	base := Config{RootDevice: "nitro-ebs", Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1}
	if _, err := base.Normalize(); err == nil {
		t.Fatal("missing experimental QEMU accepted")
	}
	base.QEMUBinary = "/tmp/qemu"
	base.Profile = "gce"
	if _, err := base.Normalize(); err == nil {
		t.Fatal("non-EC2 profile accepted")
	}
	base.Profile = "ec2"
	cfg, err := base.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Join(cfg.Args("disk.qcow2", ""), " ")
	if !strings.Contains(args, "serial=vol00000000000000000,x-pouf-ebs=on") || strings.Contains(args, "virtio-blk-pci,drive=root") {
		t.Fatalf("unexpected devices: %s", args)
	}
}

func TestNitroEBSVolumeID(t *testing.T) {
	base := Config{Profile: "ec2", RootDevice: "nitro-ebs", QEMUBinary: "/tmp/qemu", Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1}
	for _, tc := range []struct{ id, serial string }{
		{"", "vol00000000000000000"},
		{"vol-0123abcd", "vol0123abcd"},
		{"vol-0123456789abcdef0", "vol0123456789abcdef0"},
	} {
		cfg := base
		cfg.EBSVolumeID = tc.id
		cfg, err := cfg.Normalize()
		if err != nil {
			t.Fatalf("volume ID %q: %v", tc.id, err)
		}
		if tc.id == "" && cfg.EBSVolumeID != defaultEBSVolumeID {
			t.Fatalf("default ID: %q", cfg.EBSVolumeID)
		}
		if args := strings.Join(cfg.Args("disk.qcow2", ""), " "); !strings.Contains(args, "serial="+tc.serial+",x-pouf-ebs=on") {
			t.Fatalf("volume ID %q not reflected in NVMe serial: %s", tc.id, args)
		}
	}
	for _, id := range []string{"vol-", "vol-0123456", "vol-012345678", "vol-0123456789abcdef00", "vol-0123456A", "vol-0123456g", "vol-0123,foo", "vol0123abcd"} {
		cfg := base
		cfg.EBSVolumeID = id
		if _, err := cfg.Normalize(); err == nil {
			t.Errorf("accepted invalid volume ID %q", id)
		}
	}
	base.RootDevice, base.EBSVolumeID = "nvme", "vol-0123abcd"
	if _, err := base.Normalize(); err == nil {
		t.Fatal("accepted EBS volume ID with generic NVMe")
	}
	base.RootDevice, base.ProviderHardware = "", true
	if cfg, err := base.Normalize(); err != nil || cfg.RootDevice != "nitro-ebs" || cfg.EBSVolumeID != "vol-0123abcd" {
		t.Fatalf("provider-hardware volume ID: %+v, %v", cfg, err)
	}
}

func TestENARequiresExperimentalEC2Network(t *testing.T) {
	base := Config{Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1, NetworkDevice: "ena"}
	if _, err := base.Normalize(); err == nil {
		t.Fatal("accepted without binary")
	}
	base.QEMUBinary = "/tmp/qemu"
	base.Profile = "gce"
	if _, err := base.Normalize(); err == nil {
		t.Fatal("accepted GCE profile")
	}
	base.Profile = "ec2"
	base.Network = "none"
	if _, err := base.Normalize(); err == nil {
		t.Fatal("accepted disabled network")
	}
	base.Network = "isolated"
	c, err := base.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Join(c.Args("disk.qcow2", ""), " ")
	if !strings.Contains(args, "pouf-ena-experimental,netdev=pouf-net") || strings.Contains(args, "virtio-net-pci") {
		t.Fatalf("bad ENA arguments: %s", args)
	}
}

func TestGVNICRequiresExperimentalGCENetwork(t *testing.T) {
	base := Config{Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1, NetworkDevice: "gvnic", Profile: "gce"}
	if _, err := base.Normalize(); err == nil {
		t.Fatal("accepted without binary")
	}
	base.QEMUBinary = "/tmp/qemu"
	base.Profile = "ec2"
	if _, err := base.Normalize(); err == nil {
		t.Fatal("accepted EC2 profile")
	}
	base.Profile, base.Network = "gce", "none"
	if _, err := base.Normalize(); err == nil {
		t.Fatal("accepted disabled network")
	}
	base.Network = "isolated"
	c, err := base.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Join(c.Args("disk.qcow2", ""), " ")
	if !strings.Contains(args, "pouf-gve-experimental,netdev=pouf-net") || strings.Contains(args, "virtio-net-pci") {
		t.Fatalf("bad gVNIC arguments: %s", args)
	}
	for _, tc := range []struct {
		cpus int
		want string
	}{{1, "queue-pairs=1"}, {4, "queue-pairs=4"}, {16, "queue-pairs=8"}} {
		c.CPUs = tc.cpus
		args = strings.Join(c.Args("disk.qcow2", ""), " ")
		if !strings.Contains(args, tc.want) {
			t.Fatalf("CPUs %d: %s", tc.cpus, args)
		}
	}
}

func TestGCEPersistentDiskIdentitySelection(t *testing.T) {
	base := Config{RootDevice: "gce-pd", Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1}
	if _, err := base.Normalize(); err == nil {
		t.Fatal("GCE disk accepted outside GCE profile")
	}
	base.Profile = "gce"
	cfg, err := base.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Join(cfg.Args("disk.qcow2", ""), " ")
	for _, value := range []string{"virtio-scsi-pci,id=pouf-root-scsi", "scsi-hd,drive=root,bus=pouf-root-scsi.0,bootindex=0,vendor=Google,product=PersistentDisk,serial=persistent-disk-0,device_id=persistent-disk-0"} {
		if !strings.Contains(args, value) {
			t.Fatalf("missing %q in %s", value, args)
		}
	}
	if strings.Contains(args, "virtio-blk-pci,drive=root") {
		t.Fatal("unexpected virtio block device")
	}
}

func TestGCEDiskDeviceName(t *testing.T) {
	base := Config{Profile: "gce", RootDevice: "gce-pd", Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1}
	for _, name := range []string{"a", "boot-disk", "a" + strings.Repeat("b", 19), "a" + strings.Repeat("b", 35), "a" + strings.Repeat("b", 36), "a" + strings.Repeat("b", 62)} {
		cfg := base
		cfg.GCEDiskDeviceName = name
		cfg, err := cfg.Normalize()
		if err != nil || cfg.GCEDiskDeviceName != name {
			t.Fatalf("device name %q: %+v, %v", name, cfg, err)
		}
		serial := name[:min(len(name), maxGCESCSISerialBytes)]
		if args := strings.Join(cfg.Args("disk.qcow2", ""), " "); !strings.Contains(args, "serial="+serial+",device_id="+name) {
			t.Fatalf("device name %q absent from SCSI serial or identifier: %s", name, args)
		}
	}
	for _, name := range []string{"1disk", "Disk", "disk-", "disk,foo", "../bad", "a" + strings.Repeat("b", 63)} {
		cfg := base
		cfg.GCEDiskDeviceName = name
		if _, err := cfg.Normalize(); err == nil {
			t.Errorf("accepted invalid device name %q", name)
		}
	}
	base.RootDevice, base.GCEDiskDeviceName = "virtio", "boot-disk"
	if _, err := base.Normalize(); err == nil {
		t.Fatal("accepted GCE disk name with generic virtio root")
	}
	base.RootDevice, base.ProviderHardware, base.QEMUBinary = "", true, "/tmp/qemu"
	if cfg, err := base.Normalize(); err != nil || cfg.RootDevice != "gce-pd" || cfg.GCEDiskDeviceName != "boot-disk" {
		t.Fatalf("provider-hardware device name: %+v, %v", cfg, err)
	}
}

func TestAzureMachineDisablesVMwarePort(t *testing.T) {
	for _, tc := range []struct {
		profile, arch string
		want          bool
	}{
		{"azure", "amd64", true}, {"ec2", "amd64", false},
		{"gce", "amd64", false}, {"generic", "amd64", false}, {"azure", "arm64", false},
	} {
		cfg := Config{Profile: tc.profile, Arch: tc.arch, Accel: "tcg", MemoryMiB: 128, CPUs: 1}
		args := strings.Join(cfg.Args("disk", ""), " ")
		if strings.Contains(args, "vmport=off") != tc.want {
			t.Fatalf("profile=%s arch=%s: %s", tc.profile, tc.arch, args)
		}
	}
}

func TestGCEGVNICMediatedSelection(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("vfio-user endpoint requires Linux")
	}
	base := Config{Profile: "gce", RootDevice: "gce-pd", NetworkDevice: "gvnic-vfio", GCEGVNICCoherentDMA: true, Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 1024, CPUs: 2, QEMUBinary: "/tmp/qemu"}
	cfg, err := base.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Join(cfg.Args("disk.qcow2", ""), " ")
	if !strings.Contains(args, "gvnic-qtest.sock,server=off") || !strings.Contains(args, "gvnic-vfio.sock") || !strings.Contains(args, "-qtest-log") {
		t.Fatalf("missing mediated arguments: %s", args)
	}
	both := base
	both.RootDevice, both.GCENVMeCoherentDMA = "gce-nvme-vfio", true
	both, err = both.Normalize()
	if err != nil {
		t.Fatalf("combined mediated devices: %v", err)
	}
	combinedArgs := strings.Join(both.Args("disk.qcow2", ""), " ")
	if strings.Count(combinedArgs, "-qtest ") != 1 || !strings.Contains(combinedArgs, "gce-nvme-qtest.sock,server=off") || strings.Contains(combinedArgs, "gvnic-qtest.sock") {
		t.Fatalf("combined qtest arguments: %s", combinedArgs)
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.NetworkDevice = "virtio" },
		func(c *Config) { c.Accel = "kvm" },
	} {
		c := base
		change(&c)
		if _, err := c.Normalize(); err == nil {
			t.Fatalf("accepted incompatible mediated gVNIC configuration: %+v", c)
		}
	}
}

func TestEC2ENAMediatedSelection(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("vfio-user requires Linux")
	}
	base := Config{Profile: "ec2", RootDevice: "nitro-ebs-vfio", NetworkDevice: "ena-vfio", EC2ENACoherentDMA: true, Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 1024, CPUs: 2, QEMUBinary: "/tmp/qemu"}
	cfg, err := base.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Join(cfg.Args("unused", ""), " ")
	if strings.Count(args, "-qtest ") != 1 || !strings.Contains(args, "ena-qtest.sock,server=off") || !strings.Contains(args, "ena-vfio.sock") {
		t.Fatalf("incorrect mediated ENA arguments: %s", args)
	}
	for _, change := range []func(*Config){func(c *Config) { c.NetworkDevice = "virtio" }, func(c *Config) { c.Accel = "kvm" }} {
		c := base
		change(&c)
		if _, err := c.Normalize(); err == nil {
			t.Fatalf("accepted invalid mediated ENA: %+v", c)
		}
	}
}

func TestEC2EBSAndENAMediatedSelection(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("vfio-user requires Linux")
	}
	base := Config{Profile: "ec2", RootDevice: "nitro-ebs-vfio", NetworkDevice: "ena-vfio", EC2EBSCoherentDMA: true, EC2ENACoherentDMA: true, Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 1024, CPUs: 2, QEMUBinary: "/tmp/qemu"}
	cfg, err := base.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Join(cfg.Args("unused", ""), " ")
	if strings.Count(args, "-qtest ") != 1 || !strings.Contains(args, "ebs-qtest.sock,server=off") || strings.Contains(args, "ena-qtest.sock") {
		t.Fatalf("incorrect shared qtest arguments: %s", args)
	}
	for _, change := range []func(*Config){func(c *Config) { c.RootDevice = "virtio" }, func(c *Config) { c.Accel = "kvm" }} {
		c := base
		change(&c)
		if _, err := c.Normalize(); err == nil {
			t.Fatalf("accepted invalid mediated EBS: %+v", c)
		}
	}
}
