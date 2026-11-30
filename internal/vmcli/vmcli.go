// SPDX-License-Identifier: MIT OR Apache-2.0

// Package vmcli holds the argument grammar and validation behind "pouf run"
// and "pouf check", so that other programs (the e2e harness, the cluster
// command) build qemu.RunOptions from the same flags, profiles and files.
package vmcli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/alecthomas/kong"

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

// Invocation is a parsed and validated run or check command. Its options
// may be adjusted (output root, overlay attacher) before Execute.
type Invocation struct {
	Opts    qemu.RunOptions
	Image   string
	Timeout time.Duration
}

// ParseFunc parses args into root with configuration inputs folded in. It is
// the seam through which cmd/pouf supplies its complete configuration schema.
type ParseFunc func(root any, name, prefix string, in cliconfig.Inputs, stdout, stderr io.Writer, args []string, opts ...kong.Option) (*kong.Context, *cliconfig.Resolution, error)

// BaseOptions are the kong options every vm grammar needs.
func BaseOptions(name string, opts []kong.Option) []kong.Option {
	return append([]kong.Option{kong.Name(name), kong.Vars{"arch": runtime.GOARCH, "version": "pouf dev"}}, opts...)
}

// StandaloneParse is a ParseFunc for programs without the pouf grammar. The
// schema is derived from the vm grammar alone (partial: sections and profile
// keys of other commands are accepted without validation). userDir may be nil.
func StandaloneParse(userDir func() string) ParseFunc {
	return func(root any, name, prefix string, in cliconfig.Inputs, stdout, stderr io.Writer, args []string, opts ...kong.Option) (*kong.Context, *cliconfig.Resolution, error) {
		p := &cliconfig.Parser{Prefix: prefix, UserDir: userDir, Inputs: in}
		return p.Parse(root, stdout, stderr, args, BaseOptions(name, opts)...)
	}
}

// Parse parses run/check arguments. It returns a nil invocation and nil
// error when the arguments only requested help (written to stderr). A nil
// parse means StandaloneParse(nil).
func Parse(command string, args []string, stderr io.Writer, in cliconfig.Inputs, parse ParseFunc) (*Invocation, error) {
	if parse == nil {
		parse = StandaloneParse(nil)
	}
	var v Flags
	kctx, res, err := parse(&v, "pouf "+command, command, in, stderr, stderr, args)
	if err != nil {
		return nil, err
	}
	if kctx == nil {
		return nil, nil
	}
	inv, err := v.Invocation(command)
	if err != nil {
		return nil, err
	}
	if res != nil {
		inv.Opts.Invocation = ReportInvocation(res.Record(kctx))
	}
	return inv, nil
}

// Flags is the kong grammar shared by "pouf run" and "pouf check".
type Flags struct {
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
	Seed                       string        `name:"seed" placeholder:"STRING" help:"derive every identity not pinned by --instance-id from this seed (1-256 bytes of text, used verbatim as an HMAC key); default: a random seed recorded in report.json"`
	InstanceID                 string        `name:"instance-id" help:"explicit provider instance ID: EC2 i- plus 8 or 17 lowercase hex digits, GCE a nonzero decimal uint64, Azure a lowercase UUID (overrides --seed)"`
	Clock                      string        `name:"clock" placeholder:"RFC3339" help:"start the guest RTC at this time, for example 2026-11-30T00:00:00Z (whole seconds; guest time still advances)"`
	ImageSHA256                string        `name:"image-sha256" placeholder:"HEX" help:"required SHA-256 of the source image; a mismatch fails the run before the guest starts"`
	Metadata                   string        `name:"metadata" help:"ec2, gce, azure, or none; defaults to the selected profile, otherwise ec2"`
	SSH                        bool          `name:"ssh" help:"forward an automatically assigned loopback port to guest SSH"`
	SSHPort                    int           `name:"ssh-port" help:"loopback port for guest SSH (nonzero enables forwarding; --ssh uses an automatic port)"`
	UserData                   string        `name:"user-data" cfgpath:"path" help:"cloud-init user-data file"`
	AzureUserData              string        `name:"azure-user-data" cfgpath:"path" help:"Azure IMDS user-data file (at most 64 KiB), served base64-encoded at compute/userData; separate from --user-data, which Azure delivers as OVF custom data"`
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

// ReportInvocation converts the reproducibility record for report.json.
func ReportInvocation(rec *cliconfig.Record) *report.Invocation {
	inv := &report.Invocation{ProfileChain: rec.ProfileChain, Options: rec.Options}
	for _, f := range rec.ConfigFiles {
		inv.ConfigFiles = append(inv.ConfigFiles, report.ConfigFile{Path: f.Path, SHA256: f.SHA256})
	}
	return inv
}

// Invocation validates the bound flags and builds the run options.
func (v *Flags) Invocation(command string) (*Invocation, error) {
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
		Seed:                       v.Seed,
		InstanceID:                 v.InstanceID,
		Clock:                      v.Clock,
		ImageSHA256:                v.ImageSHA256,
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
	steps, err := MakeSerialSteps(v.SerialSendAfter, v.SerialSend)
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
		replacementData, readErr = ReadSmallFile(reprovisionData, 16*1024*1024)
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
	if err := LoadMetadataFiles(&metadataConfig, userData, key); err != nil {
		return nil, err
	}
	var gceConfig gce.Config
	if initialGCE != "" {
		if cfg.Metadata != "gce" {
			return nil, errors.New("--gce-metadata requires --metadata gce")
		}
		gceConfig.Initial, err = LoadMetadataUpdate(initialGCE)
		if err != nil {
			return nil, err
		}
	}
	if startupScript != "" {
		if cfg.Metadata != "gce" {
			return nil, errors.New("--startup-script requires GCE metadata")
		}
		if err := LoadStartupScript(&gceConfig, startupScript); err != nil {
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
	if v.AzureUserData != "" {
		if cfg.Metadata != "azure" {
			return nil, errors.New("--azure-user-data requires --metadata azure")
		}
		azureConfig.IMDSUserData, err = ReadSmallFile(v.AzureUserData, azure.MaxIMDSUserDataBytes)
		if err != nil {
			return nil, err
		}
	}
	if cfg.Metadata == "azure" {
		azureConfig.UserData = metadataConfig.UserData
		if metadataConfig.PublicKey != "" {
			azureConfig.PublicKeys = []string{metadataConfig.PublicKey}
		}
	}
	return &Invocation{
		Image: v.Args[0], Timeout: timeout,
		Opts: qemu.RunOptions{AzureMetadata: azureConfig, GCEMetadata: gceConfig, ReprovisionUserData: replacementData, ReprovisionCommands: reprovisionAssertions, Config: cfg, OutputRoot: root, ExpectSerial: pattern, SerialSteps: steps, Metadata: metadataConfig, AssertCommands: assertions},
	}, nil
}

// Execute inspects the image and runs the VM, printing its report to out. It
// also returns the report, which is nil if the run did not start.
func (inv *Invocation) Execute(ctx context.Context, out, stderr io.Writer) (*report.Report, error) {
	ctx, cancel := context.WithTimeout(ctx, inv.Timeout)
	defer cancel()
	info, err := image.Inspect(ctx, inv.Image)
	if err != nil {
		return nil, err
	}
	opts := inv.Opts
	opts.Image = info
	opts.OnMetadataReady = func(path string) { fmt.Fprintln(stderr, "Metadata control:", path) }
	opts.OnNetworkReady = func(info network.Snapshot) {
		if info.SSHAddress != "" {
			fmt.Fprintln(stderr, "SSH forward:", info.SSHAddress, "->", info.GuestIP+":22")
		}
	}
	result, runErr := qemu.Run(ctx, opts)
	if result != nil {
		if err := PrintJSON(out, result); err != nil {
			return result, errors.Join(runErr, err)
		}
		fmt.Fprintln(stderr, "Artifacts:", result.Directory)
	}
	return result, runErr
}

// ReadSmallFile reads path, refusing files larger than limit bytes.
func ReadSmallFile(path string, limit int64) ([]byte, error) {
	file, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, limit)
	}
	return data, nil
}

// PrintJSON writes value as indented JSON.
func PrintJSON(w io.Writer, value any) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

// LoadMetadataFiles reads the user-data and SSH public key files.
func LoadMetadataFiles(cfg *ec2.Config, userData, key string) error {
	var err error
	if userData != "" {
		cfg.UserData, err = ReadSmallFile(userData, 16*1024*1024)
		if err != nil {
			return err
		}
	}
	if key != "" {
		data, err := ReadSmallFile(key, 64*1024)
		if err != nil {
			return err
		}
		cfg.PublicKey = strings.TrimSpace(string(data))
		if !strings.HasPrefix(cfg.PublicKey, "ssh-") && !strings.HasPrefix(cfg.PublicKey, "ecdsa-") {
			return errors.New("--ssh-key must contain an SSH public key, not a private key")
		}
	}
	return nil
}

// LoadMetadataUpdate reads a GCE metadata update file.
func LoadMetadataUpdate(path string) (gce.Update, error) {
	data, err := ReadSmallFile(path, gce.MaxUpdateBytes)
	if err != nil {
		return gce.Update{}, err
	}
	return gce.DecodeUpdate(bytes.NewReader(data))
}

// LoadStartupScript merges a startup script file into cfg.
func LoadStartupScript(cfg *gce.Config, path string) error {
	data, err := ReadSmallFile(path, gce.MaxStartupScriptBytes)
	if err != nil {
		return err
	}
	if cfg.Initial.InstanceAttributes == nil {
		cfg.Initial.InstanceAttributes = map[string]*string{}
	}
	if _, exists := cfg.Initial.InstanceAttributes["startup-script"]; exists {
		return errors.New("--startup-script conflicts with startup-script in --gce-metadata")
	}
	value := string(data)
	cfg.Initial.InstanceAttributes["startup-script"] = &value
	_, err = gce.StartupScript(*cfg)
	return err
}

// MakeSerialSteps pairs serial triggers with their inputs.
func MakeSerialSteps(triggers, inputs []string) ([]qemu.SerialStep, error) {
	if len(triggers) != len(inputs) || len(triggers) > 16 {
		return nil, errors.New("serial-send and serial-send-after must have matching counts of at most 16")
	}
	steps := make([]qemu.SerialStep, len(triggers))
	for i := range triggers {
		if len(triggers[i]) == 0 || len(inputs[i]) == 0 || len(triggers[i]) > 4096 || len(inputs[i]) > 4096 {
			return nil, errors.New("serial-send and serial-send-after entries must be nonempty and at most 4096 bytes")
		}
		steps[i] = qemu.SerialStep{Trigger: triggers[i], Input: inputs[i]}
	}
	return steps, nil
}

// EgressOptions validates --egress, --egress-allow and --egress-dns and
// returns the engine configuration. A nil configuration means denied. The
// trace is attached by the caller.
func EgressOptions(mode string, allow, dns []string) (*network.EgressConfig, error) {
	switch mode {
	case "", "denied":
		if len(allow) > 0 || len(dns) > 0 {
			return nil, errors.New("--egress-allow and --egress-dns require --egress public")
		}
		return nil, nil
	case "public":
		return network.NewEgressConfig(allow, dns, nil)
	}
	return nil, fmt.Errorf("--egress must be denied or public, not %q", mode)
}

// OverlayFabricConfig is the fabric configuration of an in-process overlay
// for a provider ("ec2", "gce", "azure" or "none"). egress may be nil.
func OverlayFabricConfig(name, provider string, mtu uint16, egress *network.EgressConfig) network.FabricConfig {
	cfg := network.FabricConfig{
		Name: name, Provider: provider, MTU: mtu,
		Metadata: provider != "none", WireServer: provider == "azure", HostPlugin: provider == "azure",
		Egress: egress,
	}
	if provider == "none" {
		cfg.Provider = ""
	}
	return cfg
}
