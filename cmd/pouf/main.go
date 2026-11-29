package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/alecthomas/kong"

	"pouf/internal/cliconfig"
	"pouf/internal/clikit"
	"pouf/internal/image"
	"pouf/internal/msvmcli"
	"pouf/internal/msvmx64"
	"pouf/internal/provider/ec2"
	"pouf/internal/qemu"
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

// env carries the context and output streams to command Run methods.
type env struct {
	ctx         context.Context
	out, stderr io.Writer
}

// cli is the kong grammar of the pouf command.
type cli struct {
	Version kong.VersionFlag `name:"version" help:"Print the version and exit."`

	Inspect  inspectCmd  `cmd:"" help:"Inspect a disk image and print its details as JSON."`
	Run      runCmd      `cmd:"" help:"Boot an image in the default private network and report the result."`
	Check    checkCmd    `cmd:"" help:"Boot an image and require a guest check: --expect-serial REGEXP, --verify-provisioning, --verify-reboot, --verify-reprovisioning, --verify-startup-script, --verify-guest-agent, or --verify-vmbus-heartbeat."`
	Msvm     msvmCmd     `cmd:"" help:"Experimental Azure ARM64 serial and provisioning check (requires --image and --firmware plus --expect-serial or --verify-provisioning)."`
	MsvmX64  msvmX64Cmd  `cmd:"" name:"msvm-x64" help:"Experimental Azure x64 TCG check (requires --image and --bundle, plus --expect-serial or --verify-provisioning)."`
	Metadata metadataCmd `cmd:"" help:"Serve a synthetic metadata fixture (ec2, gce) or update a running GCE VM's metadata."`
	Cluster  clusterCmd  `cmd:"" help:"Run the instances of a TOML, YAML or JSON spec on one overlay network."`
	Config   configCmd   `cmd:"" help:"Inspect configuration files and profiles (config show)."`
	Network  networkCmd  `cmd:"" help:"Manage overlay network daemons (up, ls, down)."`
	VersionC versionCmd  `cmd:"" name:"version" help:"Print the version."`
	Help     helpCmd     `cmd:"" help:"Show help for pouf or for one command."`
}

type versionCmd struct{}

func (versionCmd) Run(e *env) error {
	_, err := fmt.Fprintln(e.out, "pouf dev")
	return err
}

// helpCmd exists so that "help" is listed; run rewrites it to --help.
type helpCmd struct {
	Command []string `arg:"" optional:"" sep:"none" help:"command to describe"`
}

func (helpCmd) Run(e *env) error { return nil }

const description = `Pouf - local cloud-image validation (development)

Use "pouf COMMAND --help" for the options of a command. The image is a positional argument.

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
A serial assertion verifies only the supplied expression, not cloud readiness.`

// newParser builds a kong parser for root with the options every pouf
// command shares. Parsing never exits the process.
func newParser(root any, out, stderr io.Writer, name string, opts ...kong.Option) (*kong.Kong, error) {
	return clikit.New(root, out, stderr, baseOptions(name, opts)...)
}

func baseOptions(name string, opts []kong.Option) []kong.Option {
	return append([]kong.Option{kong.Name(name), kong.Vars{"arch": runtime.GOARCH, "version": "pouf dev"}}, opts...)
}

// configUserDir locates the user configuration directory. Tests replace it.
var configUserDir = cliconfig.DefaultUserDir

var (
	schemaOnce sync.Once
	fullSchema *cliconfig.Schema
	schemaErr  error
)

// pouf's configuration schema, derived from the complete grammar.
func configSchema() (*cliconfig.Schema, error) {
	schemaOnce.Do(func() {
		k, err := newParser(&cli{}, io.Discard, io.Discard, "pouf")
		if err != nil {
			schemaErr = err
			return
		}
		fullSchema = cliconfig.SchemaFromModel(k.Model, "", false)
	})
	return fullSchema, schemaErr
}

// parseConfigured parses args into root with configuration files and
// profiles folded in. prefix is the command name of root ("" for the pouf
// root, "check" for a grammar of check alone).
func parseConfigured(root any, name, prefix string, in cliconfig.Inputs, stdout, stderr io.Writer, args []string, opts ...kong.Option) (*kong.Context, *cliconfig.Resolution, error) {
	schema, err := configSchema()
	if err != nil {
		return nil, nil, err
	}
	p := &cliconfig.Parser{Schema: schema, Prefix: prefix, UserDir: configUserDir, Inputs: in}
	return p.Parse(root, stdout, stderr, args, baseOptions(name, opts)...)
}

// parseRun parses args against root and runs the selected command. Help and
// version output are written to out and are not errors.
func parseRun(e *env, root any, name, desc string, args []string, opts ...kong.Option) error {
	opts = append(opts, kong.Bind(e))
	if desc != "" {
		opts = append(opts, kong.Description(desc))
	}
	prefix := strings.Join(strings.Fields(name)[1:], ".")
	kctx, _, err := parseConfigured(root, name, prefix, cliconfig.Inputs{}, e.out, e.stderr, args, opts...)
	if err != nil || kctx == nil {
		return err
	}
	return kctx.Run()
}

func run(ctx context.Context, args []string, out, stderr io.Writer) error {
	switch {
	case len(args) == 0:
		args = []string{"--help"}
	case args[0] == "help":
		args = append(append([]string(nil), args[1:]...), "--help")
	}
	var c cli
	if !strings.HasPrefix(args[0], "-") {
		k, err := newParser(&c, out, stderr, "pouf")
		if err != nil {
			return err
		}
		known := false
		for _, child := range k.Model.Children {
			known = known || child.Name == args[0]
		}
		if !known {
			return fmt.Errorf("unknown command %q; use pouf help", args[0])
		}
	}
	return parseRun(&env{ctx: ctx, out: out, stderr: stderr}, &c, "pouf", description, args)
}

// msvmCmd wraps the shared MSVM grammar of pouf-msvm.
type msvmCmd struct{ msvmcli.Command }

func (c *msvmCmd) Run(e *env) error { return c.Execute(e.ctx, e.out, e.stderr) }

type msvmX64Cmd struct {
	cliconfig.Flags

	Bundle                   string        `name:"bundle" cfgpath:"path" help:"Bazel-built experimental Azure x64 TCG bundle (alternative to explicit artifact paths)"`
	Image                    string        `name:"image" cfgpath:"path" help:"source disk image"`
	Firmware                 string        `name:"firmware" cfgpath:"path" help:"x64 MSVM firmware image"`
	QEMU                     string        `name:"qemu" cfgpath:"command" help:"plugin-enabled QEMU 11 system emulator"`
	QEMUData                 string        `name:"qemu-data" cfgpath:"path" help:"QEMU firmware data directory"`
	Plugin                   string        `name:"plugin" cfgpath:"path" help:"Bazel-built experimental VMBus plugin"`
	ExpectSerial             string        `name:"expect-serial" help:"literal guest serial marker"`
	MemoryMiB                int           `name:"memory-mib" help:"guest memory in MiB (default 1024, or 2048 with --nvme-boot or --independent-worker)"`
	DiskSizeMiB              int           `name:"disk-size-mib" help:"grow the disposable OS disk to this size in MiB"`
	AllowGuestReboot         bool          `name:"allow-guest-reboot" help:"restart the disposable VM after up to three guest reboots during a serial or provisioning check"`
	NVMeBoot                 bool          `name:"nvme-boot" help:"use experimental Q35 generic NVMe boot with VMBus services"`
	IndependentWorker        bool          `name:"independent-worker" help:"experimental 2 GiB single-vCPU VMBus worker using qtest interrupts"`
	ResourceDiskMiB          int           `name:"resource-disk-mib" help:"attach a disposable Azure resource disk of this size in MiB"`
	ProvisioningMedia        bool          `name:"provisioning-media" default:"true" help:"attach an Azure OVF CD-ROM (requires xorriso)"`
	VerifyKVP                bool          `name:"verify-kvp" help:"require guest KVP set and delete acknowledgements"`
	VerifyGuestNetwork       bool          `name:"verify-guest-network" help:"after the serial marker, require an ICMP echo reply from the isolated guest"`
	VerifyProvisioning       bool          `name:"verify-provisioning" help:"verify Azure cloud-init and guest identity using an ephemeral SSH key"`
	VerifyReprovisioning     bool          `name:"verify-reprovisioning" help:"verify provisioning again as a fresh Azure instance after capturing the stopped guest disk"`
	TimeSync                 bool          `name:"time-sync" help:"offer the experimental Hyper-V time synchronization service"`
	ShutdownService          bool          `name:"shutdown-service" help:"offer the experimental Hyper-V shutdown service"`
	VerifyShutdown           bool          `name:"verify-shutdown" help:"request VMBus shutdown after checks and require guest power-off"`
	AdminUser                string        `name:"admin-user" default:"pouf" help:"Azure provisioning admin username"`
	UserData                 string        `name:"user-data" cfgpath:"path" help:"Azure custom-data file (up to 64 KiB)"`
	ReprovisionUserData      string        `name:"reprovision-user-data" cfgpath:"path" help:"replacement custom-data file for the fresh instance (up to 64 KiB)"`
	SSHKey                   string        `name:"ssh-key" cfgpath:"path" help:"SSH public key exposed through Azure metadata"`
	SerialSendAfter          clikit.List   `name:"serial-send-after" placeholder:"VALUE" help:"literal serial-output trigger; repeat in order"`
	SerialSend               clikit.List   `name:"serial-send" placeholder:"VALUE" help:"literal serial input; repeat in order"`
	AssertCommand            clikit.List   `name:"assert-command" placeholder:"VALUE" help:"guest command to verify after provisioning; repeatable"`
	AssertReprovisionCommand clikit.List   `name:"assert-reprovision-command" placeholder:"VALUE" help:"additional guest command for the fresh instance; repeatable"`
	Timeout                  time.Duration `name:"timeout" default:"5m" help:"overall boot deadline"`
}

func (c *msvmX64Cmd) Run(e *env) error {
	var cfg msvmx64.Config
	cfg.Bundle, cfg.Image, cfg.Firmware, cfg.QEMU, cfg.QEMUData, cfg.Plugin = c.Bundle, c.Image, c.Firmware, c.QEMU, c.QEMUData, c.Plugin
	cfg.ExpectSerial, cfg.MemoryMiB, cfg.DiskSizeMiB = c.ExpectSerial, c.MemoryMiB, c.DiskSizeMiB
	cfg.AllowGuestReboot, cfg.NVMeBoot, cfg.IndependentWorker, cfg.ResourceDiskMiB = c.AllowGuestReboot, c.NVMeBoot, c.IndependentWorker, c.ResourceDiskMiB
	cfg.ProvisioningMedia, cfg.VerifyKVP, cfg.VerifyGuestNetwork = c.ProvisioningMedia, c.VerifyKVP, c.VerifyGuestNetwork
	cfg.VerifyProvisioning, cfg.VerifyReprovisioning, cfg.TimeSync = c.VerifyProvisioning, c.VerifyReprovisioning, c.TimeSync
	cfg.ShutdownService, cfg.VerifyShutdown, cfg.AdminUser = c.ShutdownService, c.VerifyShutdown, c.AdminUser
	return runMSVMX64(e, cfg, c)
}

func runMSVMX64(e *env, cfg msvmx64.Config, c *msvmX64Cmd) error {
	ctx, stderr, out := e.ctx, e.stderr, e.out
	timeout := c.Timeout
	if timeout <= 0 {
		return errors.New("msvm-x64 requires options and a positive timeout")
	}
	cfg.AssertCommands = append([]string(nil), c.AssertCommand...)
	cfg.ReprovisionCommands = append([]string(nil), c.AssertReprovisionCommand...)
	if c.ReprovisionUserData != "" {
		data, dataErr := readSmallFile(c.ReprovisionUserData, 64*1024)
		if dataErr != nil {
			return fmt.Errorf("reprovision user data: %w", dataErr)
		}
		cfg.ReprovisionUserData = data
	}
	steps, err := makeSerialSteps(c.SerialSendAfter, c.SerialSend)
	if err != nil {
		return err
	}
	for _, step := range steps {
		cfg.SerialSteps = append(cfg.SerialSteps, msvmx64.SerialStep{Trigger: step.Trigger, Input: step.Input})
	}
	var metadata ec2.Config
	if err := loadMetadataFiles(&metadata, c.UserData, c.SSHKey); err != nil {
		return err
	}
	cfg.UserData = metadata.UserData
	if metadata.PublicKey != "" {
		cfg.PublicKeys = []string{metadata.PublicKey}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cfg.Serial = stderr
	cfg.Diagnostic = func(message string) { fmt.Fprintf(stderr, "pouf: advisory: %s\n", message) }
	result, err := msvmx64.Run(ctx, cfg)
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return errors.Join(err, encoder.Encode(result))
}

type inspectCmd struct {
	cliconfig.Flags

	Timeout time.Duration `name:"timeout" default:"2m" help:"inspection deadline"`
	Args    []string      `arg:"" optional:"" name:"image" sep:"none" help:"guest disk image"`
}

func (c *inspectCmd) Run(e *env) error {
	if len(c.Args) != 1 {
		return errors.New("usage: pouf inspect [options] IMAGE")
	}
	if c.Timeout <= 0 {
		return errors.New("timeout must be positive")
	}
	ctx, cancel := context.WithTimeout(e.ctx, c.Timeout)
	defer cancel()
	info, err := image.Inspect(ctx, c.Args[0])
	if err != nil {
		return err
	}
	return printJSON(e.out, info)
}

// metadataCmd groups the metadata subcommands.
type metadataCmd struct {
	EC2    metadataEC2Cmd    `cmd:"" name:"ec2" help:"Serve a synthetic EC2 IMDS fixture."`
	GCE    metadataGCECmd    `cmd:"" name:"gce" help:"Serve a synthetic GCE metadata fixture with a control socket."`
	Update metadataUpdateCmd `cmd:"" name:"update" help:"Send a metadata update (--socket PATH --file UPDATE.json) to a running GCE VM or fixture."`
}

type metadataEC2Cmd struct {
	cliconfig.Flags

	Listen       string `name:"listen" default:"127.0.0.1:8000" help:"loopback address for the standalone synthetic fixture"`
	UserData     string `name:"user-data" cfgpath:"path" help:"user-data file"`
	SSHKey       string `name:"ssh-key" cfgpath:"path" help:"SSH public key file"`
	RequireToken bool   `name:"require-token" default:"true" help:"require IMDSv2 tokens (false permits IMDSv1)"`
	InstanceID   string `name:"instance-id" help:"synthetic instance identifier"`
	Region       string `name:"region" default:"us-east-1" help:"synthetic region"`
	Zone         string `name:"zone" help:"synthetic availability zone"`
	Hostname     string `name:"hostname" default:"pouf.local" help:"synthetic hostname"`
	PrivateIP    string `name:"private-ip" default:"10.0.2.15" help:"synthetic guest IPv4 address"`
}

func (c *metadataEC2Cmd) Run(e *env) error {
	cfg := ec2.Config{
		RequireToken: c.RequireToken, InstanceID: c.InstanceID, Region: c.Region,
		Zone: c.Zone, Hostname: c.Hostname, PrivateIP: c.PrivateIP,
	}
	if err := loadMetadataFiles(&cfg, c.UserData, c.SSHKey); err != nil {
		return err
	}
	handler, err := ec2.New(cfg, e.stderr)
	if err != nil {
		return err
	}
	return serveMetadataFixture(e.ctx, c.Listen, "EC2", handler, e.out)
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
