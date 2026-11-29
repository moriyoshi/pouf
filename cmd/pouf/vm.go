package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"pouf/internal/cliconfig"
	"pouf/internal/clikit"
	"pouf/internal/image"
	"pouf/internal/network"
	"pouf/internal/provider/azure"
	"pouf/internal/provider/ec2"
	"pouf/internal/provider/gce"
	"pouf/internal/qemu"
	"pouf/internal/report"
)

// vmFlags is the kong grammar shared by "pouf run" and "pouf check".
type vmFlags struct {
	cliconfig.Flags

	QEMUBinary                 string        `name:"qemu-binary" cfgpath:"command" help:"explicit QEMU executable path or command name"`
	AzureARM64TCGPlugin        string        `name:"azure-arm64-tcg-plugin" cfgpath:"path" help:"experimental Azure ARM64 TCG VMBus plugin"`
	AzureARM64TCGEFIBoot       string        `name:"azure-arm64-tcg-efi-boot" cfgpath:"path" help:"raw EFI-only boot volume for the experimental Azure ARM64 TCG runner"`
	AzureARM64TCGAutoEFI       bool          `name:"azure-arm64-tcg-auto-efi" help:"prepare an EFI-only boot volume from a supported Debian-style guest image"`
	AzureARM64TCGKernelVersion string        `name:"azure-arm64-tcg-kernel-version" help:"kernel version for automatic EFI preparation (auto-select if unique)"`
	AzureARM64TCGEFIVendor     string        `name:"azure-arm64-tcg-efi-vendor" help:"EFI vendor directory for automatic preparation (auto-select Debian or Ubuntu if unique)"`
	AzureARM64TCGKernelArgs    string        `name:"azure-arm64-tcg-kernel-args" help:"extra unquoted kernel arguments for automatic EFI preparation"`
	AzureARM64TCGRootPartition int           `name:"azure-arm64-tcg-root-partition" help:"GPT partition containing the ext4 root for automatic EFI preparation (auto-select if unique)"`
	VerifyVMBusHeartbeat       bool          `name:"verify-vmbus-heartbeat" help:"verify native Azure VMBus heartbeat with the experimental QEMU extension (Linux amd64 KVM)"`
	RootDevice                 string        `name:"root-device" help:"root disk controller: virtio (default), virtio-scsi, nvme, nitro-ebs, nitro-ebs-vfio, gce-pd, gce-nvme-vfio, or azure-nvme"`
	EC2EBSCoherentDMA          bool          `name:"ec2-ebs-coherent-dma" help:"experimentally mediate EC2 EBS DMA through QEMU for TCG"`
	EC2ENACoherentDMA          bool          `name:"ec2-ena-coherent-dma" help:"experimentally mediate EC2 ENA DMA through QEMU for TCG"`
	GCEGVNICCoherentDMA        bool          `name:"gce-gvnic-coherent-dma" help:"experimentally mediate GCE gVNIC DMA through QEMU for TCG"`
	GCENVMeCoherentDMA         bool          `name:"gce-nvme-coherent-dma" help:"experimentally mediate GCE NVMe DMA through QEMU for TCG"`
	EBSVolumeID                string        `name:"ebs-volume-id" help:"EC2 Nitro EBS root volume ID, for example vol-0123456789abcdef0"`
	GCEDiskDeviceName          string        `name:"gce-disk-device-name" help:"GCE Persistent Disk root device name, for example boot-disk"`
	ProviderHardware           bool          `name:"provider-hardware" help:"select provider storage and networking (Azure ARM64 TCG requires its plugin and an EFI boot volume or automatic EFI preparation)"`
	VerifyGuestNetwork         bool          `name:"verify-guest-network" help:"after the serial assertion, require an ICMP echo reply from the isolated guest"`
	CaptureNetwork             bool          `name:"capture-network" help:"record the guest's Ethernet frames to network.pcap in the run directory (bounded)"`
	Profile                    string        `name:"profile" help:"ec2, gce, azure, or generic; defaults to the metadata provider"`
	VerifyReprovisioning       bool          `name:"verify-reprovisioning" help:"capture a provisioned disk after poweroff and verify it as a new EC2 instance"`
	VerifyReboot               bool          `name:"verify-reboot" help:"verify provisioning, request a graceful reboot, and verify the next boot"`
	AllowGuestReboot           bool          `name:"allow-guest-reboot" help:"allow the guest to reboot while waiting for the requested check"`
	VerifyGuestAgent           bool          `name:"verify-guest-agent" help:"verify the direct GCE guest agent with cloud-init inactive"`
	VerifyStartupScript        bool          `name:"verify-startup-script" help:"verify the current-boot GCE startup-script service with the selected provisioning path"`
	VerifyProvisioning         bool          `name:"verify-provisioning" help:"verify selected EC2/GCE/Azure datasource and cloud-init completion over SSH"`
	SSHUser                    string        `name:"ssh-user" help:"guest login account; also selects the GCE key username or Azure OVF admin user"`
	AssertReprovisionCommand   clikit.List   `name:"assert-reprovision-command" placeholder:"VALUE" help:"additional command required only on the second instance; repeatable"`
	ReprovisionUserData        string        `name:"reprovision-user-data" cfgpath:"path" help:"replacement user-data file for the second instance; defaults to --user-data"`
	AssertCommand              clikit.List   `name:"assert-command" placeholder:"VALUE" help:"guest command that must exit successfully after provisioning; repeatable"`
	NetworkDevice              string        `name:"network-device" help:"network controller: virtio (default), experimental ena, ena-vfio, gvnic or gvnic-vfio"`
	Network                    string        `name:"network" default:"isolated" help:"isolated (DHCP, local DNS, no egress), none, or overlay:NAME (join a running pouf network)"`
	Egress                     string        `name:"egress" placeholder:"denied|public" help:"denied (default, hermetic) or public (relay guest TCP/UDP to real networks under the egress policy; not hermetic; isolated networking only)"`
	EgressAllow                clikit.List   `name:"egress-allow" placeholder:"CIDR" help:"IPv4 private range the guest may also reach with --egress public; repeatable"`
	EgressDNS                  clikit.List   `name:"egress-dns" placeholder:"ADDR[:PORT]" help:"upstream DNS resolver with --egress public (port 53 by default); repeatable"`
	InstanceName               string        `name:"instance-name" help:"instance name on an overlay network; also its DNS name NAME.pouf.internal"`
	NetworkMTU                 int           `name:"network-mtu" help:"isolated network and DHCP MTU (68-9001; device limits and defaults apply)"`
	Metadata                   string        `name:"metadata" help:"ec2, gce, azure, or none; defaults to the selected profile, otherwise ec2"`
	SSH                        bool          `name:"ssh" help:"forward an automatically assigned loopback port to guest SSH"`
	SSHPort                    int           `name:"ssh-port" help:"loopback port for guest SSH (nonzero enables forwarding; --ssh uses an automatic port)"`
	UserData                   string        `name:"user-data" cfgpath:"path" help:"cloud-init user-data file"`
	SSHKey                     string        `name:"ssh-key" cfgpath:"path" help:"SSH public key file for provider metadata"`
	StartupScript              string        `name:"startup-script" cfgpath:"path" help:"GCE inline startup script file (at most 256 KiB)"`
	GCEMetadata                string        `name:"gce-metadata" cfgpath:"path" help:"initial GCE metadata JSON file (attributes and tags)"`
	RequireToken               bool          `name:"require-token" default:"true" help:"EC2 only: require IMDSv2 tokens (false permits IMDSv1)"`
	Arch                       string        `name:"arch" default:"${arch}" help:"guest ISA: amd64 or arm64 (explicitly override for foreign images)"`
	Boot                       string        `name:"boot" help:"bios or uefi; defaults to bios on amd64, uefi on arm64"`
	Accel                      string        `name:"accel" default:"auto" help:"auto, kvm, hvf, or tcg"`
	Memory                     int           `name:"memory" default:"1024" help:"guest RAM in MiB"`
	CPUs                       int           `name:"cpus" default:"2" help:"virtual CPUs"`
	DiskSizeMiB                int           `name:"disk-size-mib" help:"grow the disposable disk to this size in MiB; guest partition/filesystem growth is separate"`
	FirmwareCode               string        `name:"firmware-code" cfgpath:"path" help:"UEFI firmware code file"`
	FirmwareVars               string        `name:"firmware-vars" cfgpath:"path" help:"UEFI variable-store template (copied for each run)"`
	NitroUEFIChainloader       string        `name:"nitro-uefi-chainloader" cfgpath:"path" help:"experimental Nitro x86-64 UEFI chainloader EFI application"`
	NitroUEFILoaderPath        string        `name:"nitro-uefi-loader-path" help:"absolute EFI path of the loader to wrap (default /EFI/BOOT/BOOTX64.EFI)"`
	Output                     string        `name:"output" cfgpath:"path" default:".pouf/runs" help:"parent directory for retained run artifacts"`
	Timeout                    time.Duration `name:"timeout" default:"1m" help:"deadline for inspection, launch, and guest observation"`
	ExpectSerial               string        `name:"expect-serial" help:"required serial-output regular expression; bounded 64 KiB matching window"`
	SerialSendAfter            clikit.List   `name:"serial-send-after" placeholder:"VALUE" help:"literal serial-output trigger; repeat to match inputs in order"`
	SerialSend                 clikit.List   `name:"serial-send" placeholder:"VALUE" help:"literal serial input; repeat to match triggers in order"`

	// Args collects the positional arguments; exactly one image is required.
	Args []string `arg:"" optional:"" name:"image" sep:"none" help:"guest disk image"`
}

// runCmd and checkCmd are the "run" and "check" commands.
type runCmd struct{ vmFlags }
type checkCmd struct{ vmFlags }

func (c *runCmd) Run(e *env) error   { return c.vmFlags.runVM(e, "run") }
func (c *checkCmd) Run(e *env) error { return c.vmFlags.runVM(e, "check") }

func (v *vmFlags) runVM(e *env, command string) error {
	inv, err := v.invocation(command)
	if err != nil {
		return err
	}
	if inv.opts.Config.Network == "overlay" {
		attacher, closeAttacher, err := overlayAttacher(e.ctx, inv.opts.Config.Overlay)
		if err != nil {
			return err
		}
		defer closeAttacher()
		inv.opts.AttachNetwork = attacher
	}
	_, err = inv.execute(e.ctx, e.out, e.stderr)
	return err
}

// vmInvocation is a parsed and validated run or check command. Its options
// may be adjusted (output root, overlay attacher) before execute.
type vmInvocation struct {
	opts    qemu.RunOptions
	image   string
	timeout time.Duration
}

// parseVMArgs parses run/check arguments. It returns a nil invocation and nil
// error when the arguments only requested help (written to stderr).
func parseVMArgs(command string, args []string, stderr io.Writer) (*vmInvocation, error) {
	return parseVMArgsConfig(command, args, stderr, cliconfig.Inputs{})
}

// parseVMArgsConfig is parseVMArgs with configuration inputs supplied by the
// caller, such as a cluster's files and an instance's profile.
func parseVMArgsConfig(command string, args []string, stderr io.Writer, in cliconfig.Inputs) (*vmInvocation, error) {
	var v vmFlags
	kctx, res, err := parseConfigured(&v, "pouf "+command, command, in, stderr, stderr, args)
	if err != nil {
		return nil, err
	}
	if kctx == nil {
		return nil, nil
	}
	inv, err := v.invocation(command)
	if err != nil {
		return nil, err
	}
	if res != nil {
		inv.opts.Invocation = reportInvocation(res.Record(kctx))
	}
	return inv, nil
}

// reportInvocation converts the reproducibility record for report.json.
func reportInvocation(rec *cliconfig.Record) *report.Invocation {
	inv := &report.Invocation{ProfileChain: rec.ProfileChain, Options: rec.Options}
	for _, f := range rec.ConfigFiles {
		inv.ConfigFiles = append(inv.ConfigFiles, report.ConfigFile{Path: f.Path, SHA256: f.SHA256})
	}
	return inv
}

// invocation validates the bound flags and builds the run options.
func (v *vmFlags) invocation(command string) (*vmInvocation, error) {
	cfg := qemu.Config{
		QEMUBinary:                 v.QEMUBinary,
		AzureARM64TCGPlugin:        v.AzureARM64TCGPlugin,
		AzureARM64TCGEFIBoot:       v.AzureARM64TCGEFIBoot,
		AzureARM64TCGAutoEFI:       v.AzureARM64TCGAutoEFI,
		AzureARM64TCGKernel:        v.AzureARM64TCGKernelVersion,
		AzureARM64TCGVendor:        v.AzureARM64TCGEFIVendor,
		AzureARM64TCGArgs:          v.AzureARM64TCGKernelArgs,
		AzureARM64TCGRootPartition: v.AzureARM64TCGRootPartition,
		VerifyVMBusHeartbeat:       v.VerifyVMBusHeartbeat,
		RootDevice:                 v.RootDevice,
		EC2EBSCoherentDMA:          v.EC2EBSCoherentDMA,
		EC2ENACoherentDMA:          v.EC2ENACoherentDMA,
		GCEGVNICCoherentDMA:        v.GCEGVNICCoherentDMA,
		GCENVMeCoherentDMA:         v.GCENVMeCoherentDMA,
		EBSVolumeID:                v.EBSVolumeID,
		GCEDiskDeviceName:          v.GCEDiskDeviceName,
		ProviderHardware:           v.ProviderHardware,
		VerifyGuestNetwork:         v.VerifyGuestNetwork,
		CaptureNetwork:             v.CaptureNetwork,
		Profile:                    v.Profile,
		VerifyReprovisioning:       v.VerifyReprovisioning,
		VerifyReboot:               v.VerifyReboot,
		AllowGuestReboot:           v.AllowGuestReboot,
		VerifyGuestAgent:           v.VerifyGuestAgent,
		VerifyStartupScript:        v.VerifyStartupScript,
		VerifyProvisioning:         v.VerifyProvisioning,
		SSHUser:                    v.SSHUser,
		NetworkDevice:              v.NetworkDevice,
		Network:                    v.Network,
		Egress:                     v.Egress,
		EgressAllow:                v.EgressAllow,
		EgressDNS:                  v.EgressDNS,
		InstanceName:               v.InstanceName,
		NetworkMTU:                 v.NetworkMTU,
		Metadata:                   v.Metadata,
		SSH:                        v.SSH,
		SSHPort:                    v.SSHPort,
		Arch:                       v.Arch,
		Boot:                       v.Boot,
		Accel:                      v.Accel,
		MemoryMiB:                  v.Memory,
		CPUs:                       v.CPUs,
		DiskSizeMiB:                v.DiskSizeMiB,
		FirmwareCode:               v.FirmwareCode,
		FirmwareVars:               v.FirmwareVars,
		NitroUEFIChainloader:       v.NitroUEFIChainloader,
		NitroUEFILoaderPath:        v.NitroUEFILoaderPath,
	}
	expect, reprovisionData, userData, key := v.ExpectSerial, v.ReprovisionUserData, v.UserData, v.SSHKey
	startupScript, initialGCE, requireToken := v.StartupScript, v.GCEMetadata, v.RequireToken
	root, timeout := v.Output, v.Timeout

	if len(v.Args) != 1 {
		return nil, fmt.Errorf("usage: pouf %s [options] IMAGE", command)
	}
	assertions, reprovisionAssertions := v.AssertCommand, v.AssertReprovisionCommand
	for _, list := range [][]string{assertions, reprovisionAssertions} {
		for _, value := range list {
			if strings.TrimSpace(value) == "" {
				return nil, errors.New("guest assertion must not be empty")
			}
		}
	}
	if timeout <= 0 {
		return nil, errors.New("timeout must be positive")
	}
	if cfg.VerifyGuestNetwork && expect == "" {
		return nil, errors.New("--verify-guest-network requires --expect-serial")
	}
	steps, err := makeSerialSteps(v.SerialSendAfter, v.SerialSend)
	if err != nil {
		return nil, err
	}
	if command == "check" && expect == "" && !cfg.VerifyProvisioning && !cfg.VerifyReboot && !cfg.VerifyReprovisioning && !cfg.VerifyStartupScript && !cfg.VerifyGuestAgent && !cfg.VerifyVMBusHeartbeat {
		return nil, errors.New("check requires --expect-serial, --verify-provisioning, --verify-reboot, --verify-reprovisioning, --verify-startup-script, --verify-guest-agent, or --verify-vmbus-heartbeat; QEMU startup alone does not establish guest boot")
	}
	if len(assertions) > 0 && !cfg.VerifyProvisioning && !cfg.VerifyReboot && !cfg.VerifyReprovisioning && !cfg.VerifyStartupScript && !cfg.VerifyGuestAgent && !cfg.VerifyVMBusHeartbeat {
		return nil, errors.New("--assert-command requires a provisioning verification mode")
	}
	if !cfg.VerifyReprovisioning && (reprovisionData != "" || len(reprovisionAssertions) > 0) {
		return nil, errors.New("--reprovision-user-data and --assert-reprovision-command require --verify-reprovisioning")
	}
	var replacementData []byte
	if reprovisionData != "" {
		var readErr error
		replacementData, readErr = readSmallFile(reprovisionData, 16*1024*1024)
		if readErr != nil {
			return nil, readErr
		}
		if replacementData == nil {
			replacementData = []byte{}
		}
	}
	var pattern *regexp.Regexp
	if expect != "" {
		pattern, err = regexp.Compile(expect)
		if err != nil {
			return nil, fmt.Errorf("serial expression: %w", err)
		}
		if pattern.MatchString("") {
			return nil, errors.New("serial expression must not match empty output")
		}
	}
	cfg, err = cfg.Normalize()
	if err != nil {
		return nil, err
	}
	if cfg.Metadata == "none" && (userData != "" || key != "") {
		return nil, errors.New("--user-data and --ssh-key require --metadata ec2, gce, or azure")
	}
	var metadataConfig ec2.Config
	metadataConfig.RequireToken = requireToken
	if err := loadMetadataFiles(&metadataConfig, userData, key); err != nil {
		return nil, err
	}
	var gceConfig gce.Config
	if initialGCE != "" {
		if cfg.Metadata != "gce" {
			return nil, errors.New("--gce-metadata requires --metadata gce")
		}
		gceConfig.Initial, err = loadMetadataUpdate(initialGCE)
		if err != nil {
			return nil, err
		}
	}
	if startupScript != "" {
		if cfg.Metadata != "gce" {
			return nil, errors.New("--startup-script requires GCE metadata")
		}
		if err := loadStartupScript(&gceConfig, startupScript); err != nil {
			return nil, err
		}
	}
	if cfg.Metadata == "gce" {
		gceConfig.UserData = metadataConfig.UserData
		if metadataConfig.PublicKey != "" {
			gceConfig.PublicKeys = []string{metadataConfig.PublicKey}
		}
		if len(gceConfig.PublicKeys) > 0 && cfg.SSHUser == "" {
			return nil, errors.New("GCE --ssh-key requires --ssh-user")
		}
	}
	var azureConfig azure.Config
	if cfg.Metadata == "azure" {
		azureConfig.UserData = metadataConfig.UserData
		if metadataConfig.PublicKey != "" {
			azureConfig.PublicKeys = []string{metadataConfig.PublicKey}
		}
	}
	return &vmInvocation{
		image: v.Args[0], timeout: timeout,
		opts: qemu.RunOptions{AzureMetadata: azureConfig, GCEMetadata: gceConfig, ReprovisionUserData: replacementData, ReprovisionCommands: reprovisionAssertions, Config: cfg, OutputRoot: root, ExpectSerial: pattern, SerialSteps: steps, Metadata: metadataConfig, AssertCommands: assertions},
	}, nil
}

// execute inspects the image and runs the VM, printing its report to out. It
// also returns the report, which is nil if the run did not start.
func (inv *vmInvocation) execute(ctx context.Context, out, stderr io.Writer) (*report.Report, error) {
	ctx, cancel := context.WithTimeout(ctx, inv.timeout)
	defer cancel()
	info, err := image.Inspect(ctx, inv.image)
	if err != nil {
		return nil, err
	}
	opts := inv.opts
	opts.Image = info
	opts.OnMetadataReady = func(path string) { fmt.Fprintln(stderr, "Metadata control:", path) }
	opts.OnNetworkReady = func(info network.Snapshot) {
		if info.SSHAddress != "" {
			fmt.Fprintln(stderr, "SSH forward:", info.SSHAddress, "->", info.GuestIP+":22")
		}
	}
	result, runErr := qemu.Run(ctx, opts)
	if result != nil {
		if err := printJSON(out, result); err != nil {
			return result, errors.Join(runErr, err)
		}
		fmt.Fprintln(stderr, "Artifacts:", result.Directory)
	}
	return result, runErr
}
