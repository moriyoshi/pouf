// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"pouf/internal/gce/gvnic"
	"pouf/internal/network"
	"pouf/internal/provider/azure"
	"pouf/internal/provider/gce"
)

type Config struct {
	AzureARM64TCGPlugin        string `json:"azure_arm64_tcg_plugin,omitempty"`
	AzureARM64TCGEFIBoot       string `json:"azure_arm64_tcg_efi_boot,omitempty"`
	AzureARM64TCGAutoEFI       bool   `json:"azure_arm64_tcg_auto_efi,omitempty"`
	AzureARM64TCGKernel        string `json:"azure_arm64_tcg_kernel_version,omitempty"`
	AzureARM64TCGVendor        string `json:"azure_arm64_tcg_efi_vendor,omitempty"`
	AzureARM64TCGArgs          string `json:"azure_arm64_tcg_kernel_args,omitempty"`
	AzureARM64TCGRootPartition int    `json:"azure_arm64_tcg_root_partition,omitempty"`
	NetworkDevice              string `json:"network_device"`
	RootDevice                 string `json:"root_device"`
	EBSVolumeID                string `json:"ebs_volume_id,omitempty"`
	GCEDiskDeviceName          string `json:"gce_disk_device_name,omitempty"`
	EC2EBSCoherentDMA          bool   `json:"ec2_ebs_coherent_dma,omitempty"`
	EC2ENACoherentDMA          bool   `json:"ec2_ena_coherent_dma,omitempty"`
	GCEGVNICCoherentDMA        bool   `json:"gce_gvnic_coherent_dma,omitempty"`
	GCENVMeCoherentDMA         bool   `json:"gce_nvme_coherent_dma,omitempty"`
	QEMUBinary                 string `json:"qemu_binary,omitempty"`
	ProviderHardware           bool   `json:"provider_hardware,omitempty"`
	VerifyGuestNetwork         bool   `json:"verify_guest_network,omitempty"`
	CaptureNetwork             bool   `json:"capture_network,omitempty"`
	// Egress is "" or "denied" (the hermetic default) or "public"; see
	// "Egress" in docs/networking/overlay-design.md. EgressAllow and EgressDNS refine "public".
	Egress               string   `json:"egress,omitempty"`
	EgressAllow          []string `json:"egress_allow,omitempty"`
	EgressDNS            []string `json:"egress_dns,omitempty"`
	VerifyVMBusHeartbeat bool     `json:"verify_vmbus_heartbeat"`
	VerifyGuestAgent     bool     `json:"verify_guest_agent"`
	VerifyStartupScript  bool     `json:"verify_startup_script"`
	VerifyReprovisioning bool     `json:"verify_reprovisioning"`
	VerifyReboot         bool     `json:"verify_reboot"`
	AllowGuestReboot     bool     `json:"allow_guest_reboot,omitempty"`
	Profile              string   `json:"profile"`
	VerifyProvisioning   bool     `json:"verify_provisioning"`
	SSHUser              string   `json:"ssh_user,omitempty"`
	Network              string   `json:"network"`
	Overlay              string   `json:"overlay,omitempty"`
	InstanceName         string   `json:"instance_name,omitempty"`
	NetworkMTU           int      `json:"network_mtu,omitempty"`
	Metadata             string   `json:"metadata"`
	SSH                  bool     `json:"ssh"`
	SSHPort              int      `json:"ssh_port"`
	Arch                 string   `json:"architecture"`
	Boot                 string   `json:"boot"`
	Accel                string   `json:"accelerator"`
	MemoryMiB            int      `json:"memory_mib"`
	CPUs                 int      `json:"cpus"`
	DiskSizeMiB          int      `json:"disk_size_mib,omitempty"`
	FirmwareCode         string   `json:"firmware_code,omitempty"`
	FirmwareVars         string   `json:"firmware_vars,omitempty"`
	NitroUEFIChainloader string   `json:"nitro_uefi_chainloader,omitempty"`
	NitroUEFILoaderPath  string   `json:"nitro_uefi_loader_path,omitempty"`
	// Seed derives every instance identity not given by InstanceID; Run
	// draws and records a random one when it is empty. InstanceID is an
	// explicit provider instance ID. Clock is the guest RTC start time
	// (RFC 3339, UTC after Normalize). ImageSHA256 is the required source
	// image digest. See identity.go.
	Seed        string `json:"seed,omitempty"`
	InstanceID  string `json:"instance_id,omitempty"`
	Clock       string `json:"clock,omitempty"`
	ImageSHA256 string `json:"image_sha256,omitempty"`
	// seedRandom marks a Seed that Run drew itself.
	seedRandom bool

	// guestMAC is the overlay lease MAC, set by Run before building QEMU
	// arguments. Empty means the fixed one-guest GuestMAC.
	guestMAC string
}

const defaultEBSVolumeID = "vol-00000000000000000"

// The SCSI backend exposes at most 36 serial bytes in VPD page 0x80.
// The explicit page 0x83 identifier can hold the full GCE device name.
const maxGCESCSISerialBytes = 36

func validGCESCSIDeviceName(name string) bool {
	return gce.ValidBootDiskName(name)
}

// AWS EBS NVMe serials omit the hyphen in the volume ID and fit in the
// controller's 20-byte serial field. Accept both short and long resource IDs.
func validEBSVolumeID(id string) bool {
	if !strings.HasPrefix(id, "vol-") || (len(id) != 12 && len(id) != 21) {
		return false
	}
	for _, c := range id[4:] {
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// Normalize makes all boot and architecture choices explicit. Architecture is
// supplied by the user; disk container formats do not establish guest ISA.
func (c Config) Normalize() (Config, error) {
	if c.DiskSizeMiB < 0 || c.DiskSizeMiB > 1048576 {
		return c, fmt.Errorf("disk size must be between 1 and 1048576 MiB, or zero to retain the source size")
	}
	if c.VerifyReboot && c.VerifyReprovisioning {
		return c, fmt.Errorf("--verify-reboot and --verify-reprovisioning are separate scenarios")
	}
	if c.VerifyVMBusHeartbeat && c.VerifyReboot {
		return c, fmt.Errorf("VMBus heartbeat and reboot verification are separate scenarios")
	}
	if c.VerifyVMBusHeartbeat {
		c.VerifyProvisioning = true
	}
	if (c.VerifyReboot && !c.VerifyGuestAgent) || c.VerifyReprovisioning || (c.VerifyStartupScript && !c.VerifyGuestAgent) {
		c.VerifyProvisioning = true
	}
	if c.Network == "" {
		c.Network = "isolated"
	}
	if name, ok := strings.CutPrefix(c.Network, "overlay:"); ok {
		c.Network, c.Overlay = "overlay", name
	}
	if c.Network != "isolated" && c.Network != "none" && c.Network != "overlay" {
		return c, fmt.Errorf("network must be isolated, none or overlay:NAME")
	}
	if c.Network == "overlay" {
		if !ValidOverlayName(c.Overlay) {
			return c, fmt.Errorf("overlay name must be a lowercase DNS label")
		}
		if !ValidOverlayName(c.InstanceName) || c.InstanceName == "gateway" || c.InstanceName == "guest" || c.InstanceName == "metadata" {
			return c, fmt.Errorf("an overlay run requires --instance-name, a lowercase DNS label other than gateway, guest or metadata")
		}
		// The vfio-user NIC endpoints and the Azure ARM64 TCG plugin take the
		// overlay lease MAC (nicMAC), but no overlay guest run has exercised
		// them yet; see docs/networking/overlay-design.md.
		if c.NetworkDevice == "ena-vfio" || c.NetworkDevice == "gvnic-vfio" || c.AzureARM64TCGPlugin != "" {
			return c, fmt.Errorf("overlay networking does not yet support vfio-user network devices or the Azure ARM64 TCG plugin: they present the overlay lease MAC, but no overlay guest run has validated them")
		}
	} else if c.Overlay != "" || c.InstanceName != "" {
		return c, fmt.Errorf("--instance-name and an overlay name require --network overlay:NAME")
	}
	if c.NetworkMTU != 0 && (!c.privateNetwork() || c.NetworkMTU < 68 || c.NetworkMTU > network.MaxMTU) {
		return c, fmt.Errorf("network MTU must be between 68 and %d and requires isolated networking", network.MaxMTU)
	}
	if c.VerifyGuestNetwork && (!c.privateNetwork() || c.VerifyReboot || c.VerifyReprovisioning) {
		return c, fmt.Errorf("--verify-guest-network requires isolated networking and cannot be combined with reboot or reprovisioning verification")
	}
	if c.CaptureNetwork && !c.privateNetwork() {
		return c, fmt.Errorf("--capture-network requires isolated or overlay networking, not --network none")
	}
	if err := c.validateEgress(); err != nil {
		return c, err
	}
	if c.Metadata == "" {
		if c.Network == "none" {
			c.Metadata = "none"
		} else if c.Profile == "gce" || c.Profile == "azure" {
			c.Metadata = c.Profile
		} else {
			c.Metadata = "ec2"
		}
	}
	if c.Metadata != "ec2" && c.Metadata != "gce" && c.Metadata != "azure" && c.Metadata != "none" {
		return c, fmt.Errorf("metadata must be ec2, gce, azure, or none")
	}
	if c.Profile == "" {
		if c.Metadata == "ec2" || c.Metadata == "gce" || c.Metadata == "azure" {
			c.Profile = c.Metadata
		} else {
			c.Profile = "generic"
		}
	}
	if c.Profile != "ec2" && c.Profile != "gce" && c.Profile != "azure" && c.Profile != "generic" {
		return c, fmt.Errorf("profile must be ec2, gce, azure, or generic")
	}
	if c.ProviderHardware {
		var root, nic string
		switch c.Profile {
		case "ec2":
			root, nic = "nitro-ebs", "ena"
			if c.RootDevice == "nitro-ebs-vfio" {
				root = c.RootDevice
			}
			if c.NetworkDevice == "ena-vfio" {
				nic = "ena-vfio"
			}
		case "gce":
			root, nic = "gce-pd", "gvnic"
			if c.RootDevice == "gce-nvme-vfio" {
				root = c.RootDevice
			}
			// First- and second-generation GCE machines also support
			// virtio-net; selecting it is explicit and does not claim gVNIC.
			if c.NetworkDevice == "virtio" || c.NetworkDevice == "gvnic-vfio" {
				nic = c.NetworkDevice
			}
		case "azure":
			if c.AzureARM64TCGPlugin == "" || (c.AzureARM64TCGEFIBoot == "" && !c.AzureARM64TCGAutoEFI) {
				return c, fmt.Errorf("Azure --provider-hardware requires the experimental ARM64 TCG plugin and an EFI boot volume or automatic EFI preparation; alternatively use pouf msvm or pouf msvm-x64")
			}
			// These are the firmware boot frontend placeholders. The runner
			// replaces the NIC and supplies the guest disk through VMBus.
			root, nic = "virtio", "virtio"
		default:
			return c, fmt.Errorf("--provider-hardware requires an EC2, GCE or Azure profile")
		}
		if (c.RootDevice != "" && c.RootDevice != root) || (c.NetworkDevice != "" && c.NetworkDevice != nic) {
			return c, fmt.Errorf("--provider-hardware conflicts with selected root or network device")
		}
		c.RootDevice, c.NetworkDevice = root, nic
	}
	if c.NetworkDevice == "" {
		c.NetworkDevice = "virtio"
	}
	if c.NetworkDevice != "virtio" && c.NetworkDevice != "ena" && c.NetworkDevice != "ena-vfio" && c.NetworkDevice != "gvnic" && c.NetworkDevice != "gvnic-vfio" {
		return c, fmt.Errorf("network device must be virtio, ena, ena-vfio, gvnic, or gvnic-vfio")
	}
	if (c.NetworkDevice == "gvnic" || c.NetworkDevice == "gvnic-vfio") && c.NetworkMTU > gvnic.MaxMTU {
		return c, fmt.Errorf("gVNIC network MTU cannot exceed %d", gvnic.MaxMTU)
	}
	if c.RootDevice == "" {
		c.RootDevice = "virtio"
	}
	if c.RootDevice != "virtio" && c.RootDevice != "virtio-scsi" && c.RootDevice != "nvme" && c.RootDevice != "nitro-ebs" && c.RootDevice != "nitro-ebs-vfio" && c.RootDevice != "gce-pd" && c.RootDevice != "gce-nvme-vfio" && c.RootDevice != "azure-nvme" {
		return c, fmt.Errorf("root device must be virtio, virtio-scsi, nvme, nitro-ebs, nitro-ebs-vfio, gce-pd, gce-nvme-vfio, or azure-nvme")
	}
	if c.RootDevice == "azure-nvme" && (c.Profile != "azure" || c.QEMUBinary == "") {
		return c, fmt.Errorf("azure-nvme requires the Azure profile and an explicit compatible QEMU binary")
	}
	if c.NetworkDevice == "ena" && (c.Profile != "ec2" || (c.Network == "none" && !c.ProviderHardware) || (c.Network != "none" && c.QEMUBinary == "")) {
		return c, fmt.Errorf("ena requires the EC2 profile and an explicit experimental QEMU binary when enabled; selecting it without networking requires --provider-hardware")
	}
	if c.NetworkDevice == "ena-vfio" && (runtime.GOOS != "linux" || c.Profile != "ec2" || !c.privateNetwork() || c.QEMUBinary == "") {
		return c, fmt.Errorf("ena-vfio requires Linux, the EC2 profile, isolated networking, and an explicit compatible QEMU binary")
	}
	if c.NetworkDevice == "gvnic-vfio" && (runtime.GOOS != "linux" || c.Profile != "gce" || !c.privateNetwork() || c.QEMUBinary == "") {
		return c, fmt.Errorf("gvnic-vfio requires Linux, the GCE profile, isolated networking, and an explicit compatible QEMU binary")
	}
	if c.NetworkDevice == "gvnic" && (c.Profile != "gce" || (c.Network == "none" && !c.ProviderHardware) || (c.Network != "none" && c.QEMUBinary == "")) {
		return c, fmt.Errorf("gvnic requires the GCE profile and an explicit experimental QEMU binary when enabled; selecting it without networking requires --provider-hardware")
	}
	if c.RootDevice == "gce-pd" && c.Profile != "gce" {
		return c, fmt.Errorf("gce-pd requires the GCE profile")
	}
	if c.RootDevice == "gce-nvme-vfio" && (runtime.GOOS != "linux" || c.Profile != "gce" || c.QEMUBinary == "") {
		return c, fmt.Errorf("gce-nvme-vfio requires Linux, the GCE profile, and an explicit compatible QEMU binary")
	}
	if c.RootDevice == "gce-nvme-vfio" && !c.GCENVMeCoherentDMA && (c.VerifyReboot || c.AllowGuestReboot) {
		return c, fmt.Errorf("gce-nvme-vfio does not yet support guest reboot within the same QEMU process")
	}
	if c.GCEDiskDeviceName != "" && c.RootDevice != "gce-pd" && c.RootDevice != "gce-nvme-vfio" {
		return c, fmt.Errorf("--gce-disk-device-name requires a GCE persistent disk root device")
	}
	if c.RootDevice == "gce-pd" || c.RootDevice == "gce-nvme-vfio" {
		if c.GCEDiskDeviceName == "" {
			c.GCEDiskDeviceName = gce.DefaultBootDiskName
		}
		if !validGCESCSIDeviceName(c.GCEDiskDeviceName) {
			return c, fmt.Errorf("--gce-disk-device-name must be a 1 to 63 character lowercase RFC 1035 name")
		}
	}
	if c.RootDevice == "nitro-ebs" && (c.Profile != "ec2" || c.QEMUBinary == "") {
		return c, fmt.Errorf("nitro-ebs requires the EC2 profile and an explicit experimental QEMU binary")
	}
	if c.RootDevice == "nitro-ebs-vfio" && (runtime.GOOS != "linux" || c.Profile != "ec2" || c.QEMUBinary == "") {
		return c, fmt.Errorf("nitro-ebs-vfio requires Linux, the EC2 profile, and an explicit compatible QEMU binary")
	}
	if c.EBSVolumeID != "" && c.RootDevice != "nitro-ebs" && c.RootDevice != "nitro-ebs-vfio" {
		return c, fmt.Errorf("--ebs-volume-id requires the nitro-ebs root device")
	}
	if c.RootDevice == "nitro-ebs" || c.RootDevice == "nitro-ebs-vfio" {
		if c.EBSVolumeID == "" {
			c.EBSVolumeID = defaultEBSVolumeID
		}
		if !validEBSVolumeID(c.EBSVolumeID) {
			return c, fmt.Errorf("--ebs-volume-id must be vol- followed by 8 or 17 lowercase hexadecimal digits")
		}
	}
	if c.Profile != "generic" && c.Metadata != "none" && c.Profile != c.Metadata {
		return c, fmt.Errorf("machine profile and metadata provider must match")
	}
	if c.VerifyVMBusHeartbeat && (c.Profile != "azure" || c.Metadata != "azure" || c.QEMUBinary == "") {
		return c, fmt.Errorf("--verify-vmbus-heartbeat requires the Azure profile/metadata and an explicit --qemu-binary extension build")
	}
	if c.VerifyReboot && c.Profile != "ec2" && c.Profile != "gce" && c.Profile != "azure" {
		return c, fmt.Errorf("reboot verification currently requires the EC2, GCE or Azure profile")
	}
	if c.VerifyReprovisioning && c.Profile != "ec2" && c.Profile != "gce" {
		return c, fmt.Errorf("reprovisioning verification currently requires the EC2 or GCE profile")
	}
	if c.VerifyReprovisioning && c.VerifyStartupScript {
		return c, fmt.Errorf("reprovisioning and startup-script verification are separate scenarios")
	}
	if c.Metadata == "azure" && c.SSHUser != "" && !azure.ValidAdminUser(c.SSHUser) {
		return c, fmt.Errorf("invalid Azure --ssh-user")
	}
	if c.Metadata == "gce" && c.SSHUser != "" && !gce.ValidSSHUser(c.SSHUser) {
		return c, fmt.Errorf("invalid GCE --ssh-user")
	}
	if c.VerifyStartupScript && (c.Profile != "gce" || c.Metadata != "gce") {
		return c, fmt.Errorf("startup-script verification requires the GCE profile and metadata")
	}
	if c.VerifyGuestAgent && c.VerifyProvisioning {
		return c, fmt.Errorf("--verify-guest-agent and --verify-provisioning select separate provisioning paths")
	}
	if c.VerifyGuestAgent && (c.Profile != "gce" || c.Metadata != "gce") {
		return c, fmt.Errorf("guest-agent verification requires the GCE profile and metadata")
	}
	if c.VerificationEnabled() {
		if !c.privateNetwork() || c.Metadata != c.Profile || (c.Profile != "ec2" && c.Profile != "gce" && c.Profile != "azure") {
			return c, fmt.Errorf("provisioning verification requires matching EC2, GCE or Azure machine profile and isolated metadata")
		}
		if c.SSHUser == "" || strings.ContainsAny(c.SSHUser, " \t\r\n\x00") {
			return c, fmt.Errorf("verification requires --ssh-user with a usable guest login account")
		}
	} else if c.SSHUser != "" && c.Metadata != "gce" && c.Metadata != "azure" {
		return c, fmt.Errorf("--ssh-user requires --verify-provisioning")
	}
	if c.SSHPort < 0 || c.SSHPort > 65535 {
		return c, fmt.Errorf("SSH port must be between 0 and 65535")
	}
	if c.SSHPort > 0 {
		c.SSH = true
	}
	if c.Network == "none" && (c.SSH || c.Metadata != "none") {
		return c, fmt.Errorf("SSH and metadata require isolated networking")
	}
	if c.Arch == "" {
		c.Arch = runtime.GOARCH
	}
	if c.Arch != "amd64" && c.Arch != "arm64" {
		return c, fmt.Errorf("architecture must be amd64 or arm64")
	}
	if c.Boot == "" {
		c.Boot = "bios"
		if c.Arch == "arm64" {
			c.Boot = "uefi"
		}
	}
	if c.Boot != "bios" && c.Boot != "uefi" {
		return c, fmt.Errorf("boot must be bios or uefi")
	}
	c, err := c.normalizeReproducibility()
	if err != nil {
		return c, err
	}
	if c.NitroUEFILoaderPath != "" && c.NitroUEFIChainloader == "" {
		return c, fmt.Errorf("--nitro-uefi-loader-path requires --nitro-uefi-chainloader")
	}
	if c.NitroUEFIChainloader != "" && (c.Profile != "ec2" || c.Arch != "amd64" || c.Boot != "uefi" || c.VerifyReprovisioning) {
		return c, fmt.Errorf("--nitro-uefi-chainloader requires EC2 x86-64 UEFI and cannot be combined with reprovisioning")
	}
	if c.Arch == "arm64" && c.Boot == "bios" {
		return c, fmt.Errorf("ARM64 requires UEFI")
	}
	if c.CPUs < 1 || c.CPUs > 256 {
		return c, fmt.Errorf("cpus must be between 1 and 256")
	}
	if c.MemoryMiB < 128 || c.MemoryMiB > 1048576 {
		return c, fmt.Errorf("memory must be between 128 and 1048576 MiB")
	}
	if c.Accel == "" || c.Accel == "auto" {
		c.Accel = "tcg"
		if c.Arch == runtime.GOARCH {
			if runtime.GOOS == "darwin" {
				c.Accel = "hvf"
			}
			if runtime.GOOS == "linux" {
				if f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0); err == nil {
					f.Close()
					c.Accel = "kvm"
				}
			}
		}
	}
	if err := validateVMBusPlatform(c, runtime.GOOS, runtime.GOARCH); err != nil {
		return c, err
	}
	switch c.Accel {
	case "tcg":
	case "kvm":
		if runtime.GOOS != "linux" || c.Arch != runtime.GOARCH {
			return c, fmt.Errorf("KVM requires Linux and matching host/guest architectures")
		}
	case "hvf":
		if runtime.GOOS != "darwin" || c.Arch != runtime.GOARCH {
			return c, fmt.Errorf("HVF requires macOS and matching host/guest architectures")
		}
	default:
		return c, fmt.Errorf("accelerator must be auto, kvm, hvf, or tcg")
	}
	if c.EC2EBSCoherentDMA && (c.RootDevice != "nitro-ebs-vfio" || c.Accel != "tcg") {
		return c, fmt.Errorf("--ec2-ebs-coherent-dma requires nitro-ebs-vfio and TCG")
	}
	if c.EC2ENACoherentDMA && (c.NetworkDevice != "ena-vfio" || c.Accel != "tcg") {
		return c, fmt.Errorf("--ec2-ena-coherent-dma requires ena-vfio and TCG")
	}
	if c.GCEGVNICCoherentDMA && (c.NetworkDevice != "gvnic-vfio" || c.Accel != "tcg") {
		return c, fmt.Errorf("--gce-gvnic-coherent-dma requires gvnic-vfio and TCG")
	}
	if c.GCENVMeCoherentDMA && (c.RootDevice != "gce-nvme-vfio" || c.Accel != "tcg") {
		return c, fmt.Errorf("--gce-nvme-coherent-dma requires gce-nvme-vfio and TCG")
	}
	if (c.AzureARM64TCGKernel != "" || c.AzureARM64TCGVendor != "" || c.AzureARM64TCGArgs != "" || c.AzureARM64TCGRootPartition != 0) && !c.AzureARM64TCGAutoEFI {
		return c, fmt.Errorf("ARM64 EFI kernel, vendor, root partition and kernel argument options require --azure-arm64-tcg-auto-efi")
	}
	if c.AzureARM64TCGRootPartition < 0 || c.AzureARM64TCGRootPartition > 4096 {
		return c, fmt.Errorf("ARM64 EFI root partition must be between 1 and 4096")
	}
	if c.AzureARM64TCGAutoEFI && c.AzureARM64TCGEFIBoot != "" {
		return c, fmt.Errorf("automatic and supplied ARM64 EFI boot volumes cannot be combined")
	}
	if c.AzureARM64TCGKernel != "" && !azureEFIVersion.MatchString(c.AzureARM64TCGKernel) {
		return c, fmt.Errorf("invalid ARM64 EFI kernel version")
	}
	if c.AzureARM64TCGVendor != "" && !azureEFIVendor.MatchString(c.AzureARM64TCGVendor) {
		return c, fmt.Errorf("invalid ARM64 EFI vendor")
	}
	if _, err := azureEFIKernelArgs(c.AzureARM64TCGArgs); err != nil {
		return c, err
	}
	if c.AzureARM64TCGPlugin != "" || c.AzureARM64TCGEFIBoot != "" || c.AzureARM64TCGAutoEFI {
		if c.AzureARM64TCGPlugin == "" || (c.AzureARM64TCGEFIBoot == "" && !c.AzureARM64TCGAutoEFI) {
			return c, fmt.Errorf("Azure ARM64 TCG requires the plugin and an EFI boot volume or automatic EFI preparation")
		}
		if c.NetworkMTU > 1500 {
			return c, fmt.Errorf("Azure ARM64 TCG NetVSP network MTU cannot exceed 1500")
		}
		if runtime.GOOS != "linux" || runtime.GOARCH != "arm64" || c.Profile != "azure" || c.Arch != "arm64" || c.Boot != "uefi" || c.Accel != "tcg" || c.CPUs != 1 || c.MemoryMiB != 1024 || c.QEMUBinary == "" || c.Network != "isolated" || c.RootDevice != "virtio" || c.NetworkDevice != "virtio" || c.VerifyReboot || c.AllowGuestReboot || c.VerifyVMBusHeartbeat {
			return c, fmt.Errorf("Azure ARM64 TCG requires Linux ARM64, Azure profile, explicit QEMU, UEFI, TCG, one CPU, 1024 MiB, isolated networking and default devices; reboot and heartbeat verification are unsupported")
		}
		for _, p := range []*string{&c.AzureARM64TCGPlugin, &c.AzureARM64TCGEFIBoot} {
			if *p == "" {
				continue
			}
			abs, err := filepath.Abs(*p)
			if err != nil {
				return c, err
			}
			st, err := os.Stat(abs)
			if err != nil || !st.Mode().IsRegular() {
				return c, fmt.Errorf("Azure ARM64 TCG input must be a regular file: %s", abs)
			}
			*p = abs
		}
		if strings.Contains(c.AzureARM64TCGPlugin, ",") {
			return c, fmt.Errorf("Azure ARM64 TCG plugin path cannot contain a comma")
		}
	}
	if c.NitroUEFIChainloader != "" {
		if c.NitroUEFILoaderPath == "" {
			c.NitroUEFILoaderPath = nitroDefaultLoader
		}
		var pathErr error
		c.NitroUEFILoaderPath, pathErr = nitroLoaderPath(c.NitroUEFILoaderPath)
		if pathErr != nil {
			return c, pathErr
		}
		if c.Accel != "tcg" {
			return c, fmt.Errorf("--nitro-uefi-chainloader currently requires TCG")
		}
		abs, err := filepath.Abs(c.NitroUEFIChainloader)
		if err != nil {
			return c, err
		}
		if err := validateNitroChainloader(abs); err != nil {
			return c, err
		}
		backup := nitroBackupPath(c.NitroUEFILoaderPath)
		if !strings.EqualFold(backup, "/EFI/BOOT/POUFORG.EFI") {
			image, err := os.ReadFile(abs)
			if err != nil {
				return c, fmt.Errorf("read Nitro chainloader: %w", err)
			}
			if _, err := patchNitroChainPath(image, backup); err != nil {
				return c, fmt.Errorf("configure Nitro chainloader: %w", err)
			}
		}
		c.NitroUEFIChainloader = abs
	}
	if c.Boot == "bios" {
		if c.FirmwareCode != "" || c.FirmwareVars != "" {
			return c, fmt.Errorf("firmware files apply only to UEFI")
		}
	} else {
		if c.FirmwareCode == "" || c.FirmwareVars == "" {
			return c, fmt.Errorf("UEFI requires --firmware-code and --firmware-vars")
		}
		for _, p := range []*string{&c.FirmwareCode, &c.FirmwareVars} {
			abs, err := filepath.Abs(*p)
			if err != nil {
				return c, err
			}
			st, err := os.Stat(abs)
			if err != nil {
				return c, fmt.Errorf("firmware: %w", err)
			}
			if !st.Mode().IsRegular() {
				return c, fmt.Errorf("firmware must be a regular file")
			}
			*p = abs
		}
	}
	if c.QEMUBinary != "" && strings.ContainsRune(c.QEMUBinary, filepath.Separator) {
		absolute, err := filepath.Abs(c.QEMUBinary)
		if err != nil {
			return c, err
		}
		c.QEMUBinary = absolute
	}
	return c, nil
}

func (c Config) Binary() string {
	if c.QEMUBinary != "" {
		return c.QEMUBinary
	}
	if c.Arch == "arm64" {
		return "qemu-system-aarch64"
	}
	return "qemu-system-x86_64"
}

// Args uses JSON for block paths so filenames cannot inject QEMU options.
// The runner starts QEMU in a short private directory for its QMP socket.
// privateNetwork reports whether the guest gets a Pouf network with DHCP, DNS
// and metadata: its own isolated network or an overlay attachment.
func (c Config) privateNetwork() bool { return c.Network == "isolated" || c.Network == "overlay" }

// nicMAC is the guest NIC's MAC: the overlay lease, or the fixed GuestMAC.
func (c Config) nicMAC() string {
	if c.guestMAC != "" {
		return c.guestMAC
	}
	return network.GuestMAC
}

// nicHardwareAddr parses a guest NIC MAC (nicMAC or an overlay lease) into
// the six bytes a device model presents. It accepts only unicast addresses.
func nicHardwareAddr(mac string) ([6]byte, error) {
	var out [6]byte
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) != len(out) || hw[0]&1 != 0 || hw.String() != mac {
		return out, fmt.Errorf("guest NIC MAC %q is not a canonical unicast Ethernet address", mac)
	}
	copy(out[:], hw)
	if out == ([6]byte{}) {
		return out, fmt.Errorf("guest NIC MAC %q is all zeros", mac)
	}
	return out, nil
}

func (c Config) Args(overlay, vars string) []string {
	machine, cpu := "q35", "host"
	if c.Arch == "arm64" {
		machine = "virt"
	} else if c.Profile == "azure" {
		// VMware's compatibility port can make guests attach VMware drivers
		// ahead of the Hyper-V devices they should discover on Azure.
		machine += ",vmport=off"
	}
	if c.Accel == "tcg" {
		cpu = "max"
		if c.Arch == "arm64" {
			cpu = "cortex-a72"
		}
	}
	if c.VerifyVMBusHeartbeat {
		cpu += ",hv-vpindex=on,hv-synic=on,hv-time=on"
	}
	externalNVMe := c.RootDevice == "nitro-ebs-vfio" || c.RootDevice == "gce-nvme-vfio"
	if c.NetworkDevice == "ena-vfio" || c.NetworkDevice == "gvnic-vfio" || externalNVMe {
		machine += ",memory-backend=pouf-mem"
	}
	args := []string{
		"-machine", machine + ",dump-guest-core=off",
		"-accel", c.Accel, "-cpu", cpu,
		"-m", fmt.Sprint(c.MemoryMiB), "-smp", fmt.Sprint(c.CPUs),
		"-nodefaults", "-display", "none", "-monitor", "none",
		"-serial", "stdio",
		"-object", "rng-random,id=rng0,filename=/dev/urandom",
		"-device", "virtio-rng-pci,rng=rng0",
		"-qmp", "unix:qmp.sock,server=on,wait=off",
	}
	args = append(args, c.rtcArgs()...)
	if !externalNVMe {
		args = append(args, "-blockdev", block("file", "root-file", overlay, false), "-blockdev", `{"driver":"qcow2","node-name":"root","file":"root-file"}`)
	}
	if c.EC2ENACoherentDMA && !c.EC2EBSCoherentDMA {
		args = append(args, "-qtest", "unix:ena-qtest.sock,server=off", "-qtest-log", os.DevNull)
	}
	if c.GCEGVNICCoherentDMA && !c.GCENVMeCoherentDMA {
		args = append(args, "-qtest", "unix:gvnic-qtest.sock,server=off", "-qtest-log", os.DevNull)
	}
	if c.NetworkDevice == "ena-vfio" || c.NetworkDevice == "gvnic-vfio" || externalNVMe {
		args = append(args, "-object", fmt.Sprintf("memory-backend-memfd,id=pouf-mem,size=%dM,share=on", c.MemoryMiB))
	}
	if c.RootDevice == "nitro-ebs-vfio" {
		args = append(args, "-device", `{"driver":"vfio-user-pci","socket":{"type":"unix","path":"ebs-vfio.sock"},"bootindex":0}`)
		if c.EC2EBSCoherentDMA {
			args = append(args, "-qtest", "unix:ebs-qtest.sock,server=off", "-qtest-log", os.DevNull)
		}
	} else if c.RootDevice == "gce-nvme-vfio" {
		args = append(args, "-device", `{"driver":"vfio-user-pci","socket":{"type":"unix","path":"gce-nvme-vfio.sock"},"bootindex":0}`)
		if c.GCENVMeCoherentDMA {
			args = append(args, "-qtest", "unix:gce-nvme-qtest.sock,server=off", "-qtest-log", os.DevNull)
		}
	} else if c.RootDevice == "nitro-ebs" {
		id := c.EBSVolumeID
		if !validEBSVolumeID(id) {
			id = defaultEBSVolumeID
		}
		args = append(args, "-device", "nvme,drive=root,serial=vol"+id[4:]+",x-pouf-ebs=on,bootindex=0")
	} else if c.RootDevice == "nvme" {
		args = append(args, "-device", "nvme,drive=root,serial=pouf-root,bootindex=0")
	} else if c.RootDevice == "azure-nvme" {
		args = append(args, "-device", "nvme,drive=root,serial=pouf-root,model=MSFT NVMe Accelerator v1.0,bootindex=0")
	} else if c.RootDevice == "virtio-scsi" || c.RootDevice == "gce-pd" {
		disk := "scsi-hd,drive=root,bus=pouf-root-scsi.0,bootindex=0"
		if c.RootDevice == "gce-pd" {
			name := c.GCEDiskDeviceName
			if !validGCESCSIDeviceName(name) {
				name = gce.DefaultBootDiskName
			}
			// The explicit identification-page value preserves the full name.
			// The serial-number page is limited by the underlying backend.
			serial := name[:min(len(name), maxGCESCSISerialBytes)]
			disk += ",vendor=Google,product=PersistentDisk,serial=" + serial + ",device_id=" + name
		}
		args = append(args, "-device", "virtio-scsi-pci,id=pouf-root-scsi", "-device", disk)
	} else {
		args = append(args, "-device", "virtio-blk-pci,drive=root,bootindex=0")
	}
	if c.VerifyVMBusHeartbeat {
		args = append(args, nativeDeviceArgs()...)
	}
	if !c.VerifyReboot && !c.AllowGuestReboot {
		args = append(args, "-no-reboot")
	}
	if c.Network == "none" {
		args = append(args, "-nic", "none")
	} else if c.NetworkDevice == "ena-vfio" {
		args = append(args, "-device", `{"driver":"vfio-user-pci","socket":{"type":"unix","path":"ena-vfio.sock"}}`)
	} else if c.NetworkDevice == "gvnic-vfio" {
		args = append(args, "-device", `{"driver":"vfio-user-pci","socket":{"type":"unix","path":"gvnic-vfio.sock"}}`)
	} else {
		device := "virtio-net-pci"
		if c.NetworkDevice == "ena" {
			device = "pouf-ena-experimental"
		} else if c.NetworkDevice == "gvnic" {
			device = "pouf-gve-experimental"
		}
		nic := device + ",netdev=pouf-net,mac=" + c.nicMAC()
		if c.NetworkDevice == "gvnic" {
			nic += fmt.Sprintf(",queue-pairs=%d", min(c.CPUs, gvnic.MaxQueuePairs))
		}
		args = append(args, "-netdev", "stream,id=pouf-net,server=off,addr.type=unix,addr.path=network.sock", "-device", nic)
	}
	if c.Boot == "uefi" {
		args = append(args,
			"-drive", "if=pflash,format=raw,unit=0,readonly=on,file="+escape(c.FirmwareCode),
			"-drive", "if=pflash,format=raw,unit=1,file="+escape(vars))
	}
	return args
}

func block(driver, name, path string, readOnly bool) string {
	b, _ := json.Marshal(map[string]any{"driver": driver, "node-name": name, "filename": path, "read-only": readOnly})
	return string(b)
}
func escape(s string) string { return strings.ReplaceAll(s, ",", ",,") }

// azureARM64TCGArgs changes only the known generic frontend emitted by Args.
// Firmware uses the separate virtio boot volume; the guest root and network
// are offered by the experimental VMBus plugin. mac is the guest NIC MAC that
// Args gave the generic NIC (Config.nicMAC); the plugin's NetVSP presents it.
// The fixed one-guest GuestMAC is the plugin's default, so its arguments stay
// unchanged for a one-guest run and a mac= option is passed only otherwise.
func azureARM64TCGArgs(args []string, plugin, disk, installer, mac string) ([]string, error) {
	if strings.ContainsAny(plugin+disk, ",\x00") {
		return nil, fmt.Errorf("Azure ARM64 TCG plugin and disk paths cannot contain commas or NUL")
	}
	if _, err := nicHardwareAddr(mac); err != nil {
		return nil, fmt.Errorf("Azure ARM64 TCG plugin: %w", err)
	}
	pluginOptions := plugin + ",guest=on,smccc11=on,kvp=on,disk=" + disk + ",net=on,async-net=on"
	if mac != network.GuestMAC {
		pluginOptions += ",mac=" + mac
	}
	out := make([]string, 0, len(args)+16)
	machine, root, netdev, nic := false, false, false, false
	for i := 0; i < len(args); i++ {
		if i+1 < len(args) && args[i] == "-machine" && strings.HasPrefix(args[i+1], "virt,") {
			out = append(out, args[i], args[i+1]+",gic-version=3")
			machine = true
			i++
			continue
		}
		if i+1 < len(args) && args[i] == "-device" && args[i+1] == "virtio-blk-pci,drive=root,bootindex=0" {
			out = append(out, args[i], "virtio-blk-pci,drive=root,bootindex=1")
			root = true
			i++
			continue
		}
		if i+1 < len(args) && args[i] == "-netdev" && args[i+1] == "stream,id=pouf-net,server=off,addr.type=unix,addr.path=network.sock" {
			netdev = true
			i++
			continue
		}
		if i+1 < len(args) && args[i] == "-device" && args[i+1] == "virtio-net-pci,netdev=pouf-net,mac="+mac {
			nic = true
			i++
			continue
		}
		out = append(out, args[i])
	}
	if !machine || !root || !netdev || !nic {
		return nil, fmt.Errorf("unexpected Azure ARM64 TCG frontend arguments")
	}
	out = append(out, "-nic", "none", "-qtest", "unix:pouf-net-wake.sock,server=on,wait=off", "-qtest-log", os.DevNull,
		"-plugin", pluginOptions, "-d", "plugin",
		"-blockdev", block("file", "pouf-acpi-file", installer, true),
		"-blockdev", `{"driver":"raw","node-name":"pouf-acpi","file":"pouf-acpi-file","read-only":true}`,
		"-device", "virtio-blk-pci,drive=pouf-acpi,bootindex=0")
	return out, nil
}

// VerificationEnabled selects checks that require managed key delivery and SSH.
func (c Config) VerificationEnabled() bool { return c.VerifyProvisioning || c.VerifyGuestAgent }

// EgressEnabled reports whether the run's own network relays guest egress.
func (c Config) EgressEnabled() bool { return c.Egress == "public" }

// validateEgress checks the --egress* options.
func (c Config) validateEgress() error {
	switch c.Egress {
	case "", "denied", "public":
	default:
		return fmt.Errorf("--egress must be denied or public, not %q", c.Egress)
	}
	if c.Network == "overlay" && (c.Egress == "public" || len(c.EgressAllow) > 0 || len(c.EgressDNS) > 0) {
		return fmt.Errorf("egress is set by the overlay: pouf network up --egress / cluster spec egress (not --egress* on a run joining overlay:%s)", c.Overlay)
	}
	if c.Egress != "public" {
		if len(c.EgressAllow) > 0 || len(c.EgressDNS) > 0 {
			return fmt.Errorf("--egress-allow and --egress-dns require --egress public")
		}
		return nil
	}
	if !c.privateNetwork() {
		return fmt.Errorf("--egress public requires isolated networking, not --network none")
	}
	if _, err := network.NewEgressConfig(c.EgressAllow, c.EgressDNS, nil); err != nil {
		return err
	}
	return nil
}
