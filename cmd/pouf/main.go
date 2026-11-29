package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"

	"pouf/internal/image"
	"pouf/internal/msvmcli"
	"pouf/internal/msvmx64"
	"pouf/internal/network"
	"pouf/internal/provider/azure"
	"pouf/internal/provider/ec2"
	"pouf/internal/provider/gce"
	"pouf/internal/qemu"
	"pouf/internal/report"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "pouf:", err)
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			os.Exit(124)
		case errors.Is(err, context.Canceled):
			os.Exit(130)
		default:
			os.Exit(1)
		}
	}
}

func run(ctx context.Context, args []string, out, stderr io.Writer) error {
	if len(args) == 0 {
		usage(out)
		return nil
	}
	switch args[0] {
	case "help", "--help", "-h":
		usage(out)
		return nil
	case "version", "--version":
		fmt.Fprintln(out, "pouf dev")
		return nil
	case "inspect":
		return inspect(ctx, args[1:], out, stderr)
	case "run", "check":
		return runVM(ctx, args[0], args[1:], out, stderr)
	case "msvm":
		return msvmcli.Run(ctx, args[1:], out, stderr)
	case "msvm-x64":
		return runMSVMX64(ctx, args[1:], out, stderr)
	case "metadata":
		return metadata(ctx, args[1:], out, stderr)
	case "cluster":
		return cluster(ctx, args[1:], out, stderr)
	case "network":
		return networkCommand(ctx, args[1:], out, stderr)
	default:
		return fmt.Errorf("unknown command %q; use pouf help", args[0])
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `Pouf — local cloud-image validation (development)

Usage:
  pouf inspect [--timeout 2m] IMAGE
  pouf run [options] IMAGE
  pouf check [--expect-serial REGEXP | --verify-provisioning | --verify-reboot | --verify-reprovisioning | --verify-startup-script | --verify-guest-agent | --verify-vmbus-heartbeat] [options] IMAGE
  pouf msvm --image IMAGE --firmware MSVM.fd [--expect-serial TEXT | --verify-provisioning] [options]
  pouf msvm-x64 --image IMAGE --bundle DIR [--expect-serial TEXT | --verify-provisioning]
  pouf metadata ec2|gce [options]
  pouf metadata update --socket PATH --file UPDATE.json
  pouf cluster SPEC.json
  pouf network up|ls|down [options]
  pouf version

Use "pouf COMMAND --help" for options. Place options before IMAGE.

The default private network supplies DHCP, local DNS, and synthetic EC2 IMDS.
Host/internet egress is denied. EC2 provisioning checks are optional.
GCE cloud-init verification is available with --profile gce.
Azure cloud-init verification is available with --profile azure (requires xorriso).
Experimental native VMBus checks use --verify-vmbus-heartbeat and an explicit
--qemu-binary extension build on Linux/amd64 KVM.
The experimental msvm command checks Azure ARM64 serial output and provisioning
on Linux/ARM64 KVM.
The experimental msvm-x64 command checks Azure x64 guests using TCG and one vCPU.
GCE native provisioning checks use --verify-guest-agent with cloud-init inactive.
A serial assertion verifies only the supplied expression, not cloud readiness.
`)
}

func runMSVMX64(ctx context.Context, args []string, out, stderr io.Writer) error {
	f := flags("msvm-x64", stderr)
	var cfg msvmx64.Config
	f.StringVar(&cfg.Bundle, "bundle", "", "Bazel-built experimental Azure x64 TCG bundle (alternative to explicit artifact paths)")
	f.StringVar(&cfg.Image, "image", "", "source disk image")
	f.StringVar(&cfg.Firmware, "firmware", "", "x64 MSVM firmware image")
	f.StringVar(&cfg.QEMU, "qemu", "", "plugin-enabled QEMU 11 system emulator")
	f.StringVar(&cfg.QEMUData, "qemu-data", "", "QEMU firmware data directory")
	f.StringVar(&cfg.Plugin, "plugin", "", "Bazel-built experimental VMBus plugin")
	f.StringVar(&cfg.ExpectSerial, "expect-serial", "", "literal guest serial marker")
	f.IntVar(&cfg.MemoryMiB, "memory-mib", 0, "guest memory in MiB (default 1024, or 2048 with --nvme-boot or --independent-worker)")
	f.IntVar(&cfg.DiskSizeMiB, "disk-size-mib", 0, "grow the disposable OS disk to this size in MiB")
	f.BoolVar(&cfg.AllowGuestReboot, "allow-guest-reboot", false, "restart the disposable VM after up to three guest reboots during a serial or provisioning check")
	f.BoolVar(&cfg.NVMeBoot, "nvme-boot", false, "use experimental Q35 generic NVMe boot with VMBus services")
	f.BoolVar(&cfg.IndependentWorker, "independent-worker", false, "experimental 2 GiB single-vCPU VMBus worker using qtest interrupts")
	f.IntVar(&cfg.ResourceDiskMiB, "resource-disk-mib", 0, "attach a disposable Azure resource disk of this size in MiB")
	f.BoolVar(&cfg.ProvisioningMedia, "provisioning-media", true, "attach an Azure OVF CD-ROM (requires xorriso)")
	f.BoolVar(&cfg.VerifyKVP, "verify-kvp", false, "require guest KVP set and delete acknowledgements")
	f.BoolVar(&cfg.VerifyGuestNetwork, "verify-guest-network", false, "after the serial marker, require an ICMP echo reply from the isolated guest")
	f.BoolVar(&cfg.VerifyProvisioning, "verify-provisioning", false, "verify Azure cloud-init and guest identity using an ephemeral SSH key")
	f.BoolVar(&cfg.VerifyReprovisioning, "verify-reprovisioning", false, "verify provisioning again as a fresh Azure instance after capturing the stopped guest disk")
	f.BoolVar(&cfg.TimeSync, "time-sync", false, "offer the experimental Hyper-V time synchronization service")
	f.BoolVar(&cfg.ShutdownService, "shutdown-service", false, "offer the experimental Hyper-V shutdown service")
	f.BoolVar(&cfg.VerifyShutdown, "verify-shutdown", false, "request VMBus shutdown after checks and require guest power-off")
	f.StringVar(&cfg.AdminUser, "admin-user", "pouf", "Azure provisioning admin username")
	userData := f.String("user-data", "", "Azure custom-data file (up to 64 KiB)")
	reprovisionData := f.String("reprovision-user-data", "", "replacement custom-data file for the fresh instance (up to 64 KiB)")
	sshKey := f.String("ssh-key", "", "SSH public key exposed through Azure metadata")
	var serialAfter, serialSend, assertions, reprovisionAssertions literalList
	f.Var(&serialAfter, "serial-send-after", "literal serial-output trigger; repeat in order")
	f.Var(&serialSend, "serial-send", "literal serial input; repeat in order")
	f.Var(&assertions, "assert-command", "guest command to verify after provisioning; repeatable")
	f.Var(&reprovisionAssertions, "assert-reprovision-command", "additional guest command for the fresh instance; repeatable")
	timeout := f.Duration("timeout", 5*time.Minute, "overall boot deadline")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if f.NArg() != 0 || *timeout <= 0 {
		return errors.New("msvm-x64 requires options and a positive timeout")
	}
	cfg.AssertCommands = append([]string(nil), assertions...)
	cfg.ReprovisionCommands = append([]string(nil), reprovisionAssertions...)
	if *reprovisionData != "" {
		data, dataErr := readSmallFile(*reprovisionData, 64*1024)
		if dataErr != nil {
			return fmt.Errorf("reprovision user data: %w", dataErr)
		}
		cfg.ReprovisionUserData = data
	}
	steps, err := makeSerialSteps(serialAfter, serialSend)
	if err != nil {
		return err
	}
	for _, step := range steps {
		cfg.SerialSteps = append(cfg.SerialSteps, msvmx64.SerialStep{Trigger: step.Trigger, Input: step.Input})
	}
	var metadata ec2.Config
	if err := loadMetadataFiles(&metadata, *userData, *sshKey); err != nil {
		return err
	}
	cfg.UserData = metadata.UserData
	if metadata.PublicKey != "" {
		cfg.PublicKeys = []string{metadata.PublicKey}
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	cfg.Serial = stderr
	cfg.Diagnostic = func(message string) { fmt.Fprintf(stderr, "pouf: advisory: %s\n", message) }
	result, err := msvmx64.Run(ctx, cfg)
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return errors.Join(err, encoder.Encode(result))
}

func flags(name string, w io.Writer) *flag.FlagSet {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(w)
	return f
}

func inspect(ctx context.Context, args []string, out, stderr io.Writer) error {
	f := flags("inspect", stderr)
	timeout := f.Duration("timeout", 2*time.Minute, "inspection deadline")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if f.NArg() != 1 {
		return errors.New("usage: pouf inspect [options] IMAGE")
	}
	if *timeout <= 0 {
		return errors.New("timeout must be positive")
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	info, err := image.Inspect(ctx, f.Arg(0))
	if err != nil {
		return err
	}
	return printJSON(out, info)
}

func runVM(ctx context.Context, command string, args []string, out, stderr io.Writer) error {
	inv, err := parseVMArgs(command, args, stderr)
	if inv == nil {
		return err
	}
	if inv.opts.Config.Network == "overlay" {
		attacher, closeAttacher, err := overlayAttacher(ctx, inv.opts.Config.Overlay)
		if err != nil {
			return err
		}
		defer closeAttacher()
		inv.opts.AttachNetwork = attacher
	}
	_, err = inv.execute(ctx, out, stderr)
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
// error when the arguments only requested help.
func parseVMArgs(command string, args []string, stderr io.Writer) (*vmInvocation, error) {
	f := flags(command, stderr)
	var cfg qemu.Config
	f.StringVar(&cfg.QEMUBinary, "qemu-binary", "", "explicit QEMU executable path or command name")
	f.StringVar(&cfg.AzureARM64TCGPlugin, "azure-arm64-tcg-plugin", "", "experimental Azure ARM64 TCG VMBus plugin")
	f.StringVar(&cfg.AzureARM64TCGEFIBoot, "azure-arm64-tcg-efi-boot", "", "raw EFI-only boot volume for the experimental Azure ARM64 TCG runner")
	f.BoolVar(&cfg.AzureARM64TCGAutoEFI, "azure-arm64-tcg-auto-efi", false, "prepare an EFI-only boot volume from a supported Debian-style guest image")
	f.StringVar(&cfg.AzureARM64TCGKernel, "azure-arm64-tcg-kernel-version", "", "kernel version for automatic EFI preparation (auto-select if unique)")
	f.StringVar(&cfg.AzureARM64TCGVendor, "azure-arm64-tcg-efi-vendor", "", "EFI vendor directory for automatic preparation (auto-select Debian or Ubuntu if unique)")
	f.StringVar(&cfg.AzureARM64TCGArgs, "azure-arm64-tcg-kernel-args", "", "extra unquoted kernel arguments for automatic EFI preparation")
	f.IntVar(&cfg.AzureARM64TCGRootPartition, "azure-arm64-tcg-root-partition", 0, "GPT partition containing the ext4 root for automatic EFI preparation (auto-select if unique)")
	f.BoolVar(&cfg.VerifyVMBusHeartbeat, "verify-vmbus-heartbeat", false, "verify native Azure VMBus heartbeat with the experimental QEMU extension (Linux amd64 KVM)")
	f.StringVar(&cfg.RootDevice, "root-device", "", "root disk controller: virtio (default), virtio-scsi, nvme, nitro-ebs, nitro-ebs-vfio, gce-pd, gce-nvme-vfio, or azure-nvme")
	f.BoolVar(&cfg.EC2EBSCoherentDMA, "ec2-ebs-coherent-dma", false, "experimentally mediate EC2 EBS DMA through QEMU for TCG")
	f.BoolVar(&cfg.EC2ENACoherentDMA, "ec2-ena-coherent-dma", false, "experimentally mediate EC2 ENA DMA through QEMU for TCG")
	f.BoolVar(&cfg.GCEGVNICCoherentDMA, "gce-gvnic-coherent-dma", false, "experimentally mediate GCE gVNIC DMA through QEMU for TCG")
	f.BoolVar(&cfg.GCENVMeCoherentDMA, "gce-nvme-coherent-dma", false, "experimentally mediate GCE NVMe DMA through QEMU for TCG")
	f.StringVar(&cfg.EBSVolumeID, "ebs-volume-id", "", "EC2 Nitro EBS root volume ID, for example vol-0123456789abcdef0")
	f.StringVar(&cfg.GCEDiskDeviceName, "gce-disk-device-name", "", "GCE Persistent Disk root device name, for example boot-disk")
	f.BoolVar(&cfg.ProviderHardware, "provider-hardware", false, "select provider storage and networking (Azure ARM64 TCG requires its plugin and an EFI boot volume or automatic EFI preparation)")
	f.BoolVar(&cfg.VerifyGuestNetwork, "verify-guest-network", false, "after the serial assertion, require an ICMP echo reply from the isolated guest")
	f.BoolVar(&cfg.CaptureNetwork, "capture-network", false, "record the guest's Ethernet frames to network.pcap in the run directory (bounded)")
	f.StringVar(&cfg.Profile, "profile", "", "ec2, gce, azure, or generic; defaults to the metadata provider")
	f.BoolVar(&cfg.VerifyReprovisioning, "verify-reprovisioning", false, "capture a provisioned disk after poweroff and verify it as a new EC2 instance")
	f.BoolVar(&cfg.VerifyReboot, "verify-reboot", false, "verify provisioning, request a graceful reboot, and verify the next boot")
	f.BoolVar(&cfg.AllowGuestReboot, "allow-guest-reboot", false, "allow the guest to reboot while waiting for the requested check")
	f.BoolVar(&cfg.VerifyGuestAgent, "verify-guest-agent", false, "verify the direct GCE guest agent with cloud-init inactive")
	f.BoolVar(&cfg.VerifyStartupScript, "verify-startup-script", false, "verify the current-boot GCE startup-script service with the selected provisioning path")
	f.BoolVar(&cfg.VerifyProvisioning, "verify-provisioning", false, "verify selected EC2/GCE/Azure datasource and cloud-init completion over SSH")
	f.StringVar(&cfg.SSHUser, "ssh-user", "", "guest login account; also selects the GCE key username or Azure OVF admin user")
	var assertions, reprovisionAssertions stringList
	f.Var(&reprovisionAssertions, "assert-reprovision-command", "additional command required only on the second instance; repeatable")
	reprovisionData := f.String("reprovision-user-data", "", "replacement user-data file for the second instance; defaults to --user-data")
	f.Var(&assertions, "assert-command", "guest command that must exit successfully after provisioning; repeatable")
	f.StringVar(&cfg.NetworkDevice, "network-device", "", "network controller: virtio (default), experimental ena, ena-vfio, gvnic or gvnic-vfio")
	f.StringVar(&cfg.Network, "network", "isolated", "isolated (DHCP, local DNS, no egress), none, or overlay:NAME (join a running pouf network)")
	f.StringVar(&cfg.InstanceName, "instance-name", "", "instance name on an overlay network; also its DNS name NAME.pouf.internal")
	f.IntVar(&cfg.NetworkMTU, "network-mtu", 0, "isolated network and DHCP MTU (68-9001; device limits and defaults apply)")
	f.StringVar(&cfg.Metadata, "metadata", "", "ec2, gce, azure, or none; defaults to the selected profile, otherwise ec2")
	f.BoolVar(&cfg.SSH, "ssh", false, "forward an automatically assigned loopback port to guest SSH")
	f.IntVar(&cfg.SSHPort, "ssh-port", 0, "loopback port for guest SSH (nonzero enables forwarding; --ssh uses an automatic port)")
	userData := f.String("user-data", "", "cloud-init user-data file")
	key := f.String("ssh-key", "", "SSH public key file for provider metadata")
	startupScript := f.String("startup-script", "", "GCE inline startup script file (at most 256 KiB)")
	initialGCE := f.String("gce-metadata", "", "initial GCE metadata JSON file (attributes and tags)")
	requireToken := f.Bool("require-token", true, "EC2 only: require IMDSv2 tokens (false permits IMDSv1)")
	f.StringVar(&cfg.Arch, "arch", runtime.GOARCH, "guest ISA: amd64 or arm64 (explicitly override for foreign images)")
	f.StringVar(&cfg.Boot, "boot", "", "bios or uefi; defaults to bios on amd64, uefi on arm64")
	f.StringVar(&cfg.Accel, "accel", "auto", "auto, kvm, hvf, or tcg")
	f.IntVar(&cfg.MemoryMiB, "memory", 1024, "guest RAM in MiB")
	f.IntVar(&cfg.CPUs, "cpus", 2, "virtual CPUs")
	f.IntVar(&cfg.DiskSizeMiB, "disk-size-mib", 0, "grow the disposable disk to this size in MiB; guest partition/filesystem growth is separate")
	f.StringVar(&cfg.FirmwareCode, "firmware-code", "", "UEFI firmware code file")
	f.StringVar(&cfg.FirmwareVars, "firmware-vars", "", "UEFI variable-store template (copied for each run)")
	f.StringVar(&cfg.NitroUEFIChainloader, "nitro-uefi-chainloader", "", "experimental Nitro x86-64 UEFI chainloader EFI application")
	f.StringVar(&cfg.NitroUEFILoaderPath, "nitro-uefi-loader-path", "", "absolute EFI path of the loader to wrap (default /EFI/BOOT/BOOTX64.EFI)")
	root := f.String("output", ".pouf/runs", "parent directory for retained run artifacts")
	timeout := f.Duration("timeout", time.Minute, "deadline for inspection, launch, and guest observation")
	expect := f.String("expect-serial", "", "required serial-output regular expression; bounded 64 KiB matching window")
	var serialAfter, serialSend literalList
	f.Var(&serialAfter, "serial-send-after", "literal serial-output trigger; repeat to match inputs in order")
	f.Var(&serialSend, "serial-send", "literal serial input; repeat to match triggers in order")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, nil
		}
		return nil, err
	}
	if f.NArg() != 1 {
		return nil, fmt.Errorf("usage: pouf %s [options] IMAGE", command)
	}
	if *timeout <= 0 {
		return nil, errors.New("timeout must be positive")
	}
	if cfg.VerifyGuestNetwork && *expect == "" {
		return nil, errors.New("--verify-guest-network requires --expect-serial")
	}
	steps, err := makeSerialSteps(serialAfter, serialSend)
	if err != nil {
		return nil, err
	}
	if command == "check" && *expect == "" && !cfg.VerifyProvisioning && !cfg.VerifyReboot && !cfg.VerifyReprovisioning && !cfg.VerifyStartupScript && !cfg.VerifyGuestAgent && !cfg.VerifyVMBusHeartbeat {
		return nil, errors.New("check requires --expect-serial, --verify-provisioning, --verify-reboot, --verify-reprovisioning, --verify-startup-script, --verify-guest-agent, or --verify-vmbus-heartbeat; QEMU startup alone does not establish guest boot")
	}
	if len(assertions) > 0 && !cfg.VerifyProvisioning && !cfg.VerifyReboot && !cfg.VerifyReprovisioning && !cfg.VerifyStartupScript && !cfg.VerifyGuestAgent && !cfg.VerifyVMBusHeartbeat {
		return nil, errors.New("--assert-command requires a provisioning verification mode")
	}
	if !cfg.VerifyReprovisioning && (*reprovisionData != "" || len(reprovisionAssertions) > 0) {
		return nil, errors.New("--reprovision-user-data and --assert-reprovision-command require --verify-reprovisioning")
	}
	var replacementData []byte
	if *reprovisionData != "" {
		var readErr error
		replacementData, readErr = readSmallFile(*reprovisionData, 16*1024*1024)
		if readErr != nil {
			return nil, readErr
		}
		if replacementData == nil {
			replacementData = []byte{}
		}
	}
	var pattern *regexp.Regexp
	if *expect != "" {
		pattern, err = regexp.Compile(*expect)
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
	if cfg.Metadata == "none" && (*userData != "" || *key != "") {
		return nil, errors.New("--user-data and --ssh-key require --metadata ec2, gce, or azure")
	}
	var metadataConfig ec2.Config
	metadataConfig.RequireToken = *requireToken
	if err := loadMetadataFiles(&metadataConfig, *userData, *key); err != nil {
		return nil, err
	}
	var gceConfig gce.Config
	if *initialGCE != "" {
		if cfg.Metadata != "gce" {
			return nil, errors.New("--gce-metadata requires --metadata gce")
		}
		gceConfig.Initial, err = loadMetadataUpdate(*initialGCE)
		if err != nil {
			return nil, err
		}
	}
	if *startupScript != "" {
		if cfg.Metadata != "gce" {
			return nil, errors.New("--startup-script requires GCE metadata")
		}
		if err := loadStartupScript(&gceConfig, *startupScript); err != nil {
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
		image: f.Arg(0), timeout: *timeout,
		opts: qemu.RunOptions{AzureMetadata: azureConfig, GCEMetadata: gceConfig, ReprovisionUserData: replacementData, ReprovisionCommands: reprovisionAssertions, Config: cfg, OutputRoot: *root, ExpectSerial: pattern, SerialSteps: steps, Metadata: metadataConfig, AssertCommands: assertions},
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

func metadata(ctx context.Context, args []string, out, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: pouf metadata ec2|gce [options]")
	}
	if args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(out, "Usage: pouf metadata ec2|gce [--listen 127.0.0.1:8000] [--user-data FILE] [--ssh-key FILE]")
		return nil
	}
	if args[0] == "update" {
		return metadataUpdate(ctx, args[1:], out, stderr)
	}
	if args[0] == "gce" {
		return metadataGCE(ctx, args[1:], out, stderr)
	}
	if args[0] != "ec2" {
		return fmt.Errorf("metadata provider %q is not implemented", args[0])
	}
	f := flags("metadata ec2", stderr)
	listen := f.String("listen", "127.0.0.1:8000", "loopback address for the standalone synthetic fixture")
	userData := f.String("user-data", "", "user-data file")
	key := f.String("ssh-key", "", "SSH public key file")
	var cfg ec2.Config
	f.BoolVar(&cfg.RequireToken, "require-token", true, "require IMDSv2 tokens (false permits IMDSv1)")
	f.StringVar(&cfg.InstanceID, "instance-id", "", "synthetic instance identifier")
	f.StringVar(&cfg.Region, "region", "us-east-1", "synthetic region")
	f.StringVar(&cfg.Zone, "zone", "", "synthetic availability zone")
	f.StringVar(&cfg.Hostname, "hostname", "pouf.local", "synthetic hostname")
	f.StringVar(&cfg.PrivateIP, "private-ip", "10.0.2.15", "synthetic guest IPv4 address")
	if err := f.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected metadata arguments")
	}
	if err := loadMetadataFiles(&cfg, *userData, *key); err != nil {
		return err
	}
	handler, err := ec2.New(cfg, stderr)
	if err != nil {
		return err
	}
	return serveMetadataFixture(ctx, *listen, "EC2", handler, out)
}

func readSmallFile(path string, limit int64) ([]byte, error) {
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
func printJSON(w io.Writer, value any) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

func loadMetadataFiles(cfg *ec2.Config, userData, key string) error {
	var err error
	if userData != "" {
		cfg.UserData, err = readSmallFile(userData, 16*1024*1024)
		if err != nil {
			return err
		}
	}
	if key != "" {
		data, err := readSmallFile(key, 64*1024)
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

type stringList []string

// Serial input is literal: a carriage return or spaces are meaningful.
type literalList []string

func (s *literalList) String() string { return "" }
func (s *literalList) Set(value string) error {
	*s = append(*s, value)
	return nil
}

func makeSerialSteps(triggers, inputs []string) ([]qemu.SerialStep, error) {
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

func (s *stringList) String() string { return strings.Join(*s, "; ") }
func (s *stringList) Set(value string) error {
	if strings.TrimSpace(value) == "" {
		return errors.New("guest assertion must not be empty")
	}
	*s = append(*s, value)
	return nil
}
