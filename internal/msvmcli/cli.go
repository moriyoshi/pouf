// SPDX-License-Identifier: MIT OR Apache-2.0

// Package msvmcli implements the experimental Azure ARM64 serial boot check.
package msvmcli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/alecthomas/kong"

	"pouf/internal/cliconfig"
	"pouf/internal/clikit"
	"pouf/internal/repro"
)

type options struct {
	image, firmware, marker, tempRoot, userData string
	serialSendAfter, serialSend                 string
	sshUser                                     string
	verifyProvisioning                          bool
	verifyNetworkReopen                         bool
	verifyGuestNetwork                          bool
	verifyAgentGoalState                        bool
	verifyKVPExchange                           bool
	verifyStorageIO                             bool
	verifyShutdown                              bool
	timeSync                                    bool
	releasedFirmwareCompat                      bool
	serialConsole                               bool
	commands                                    []string
	memory, cpus, resourceDiskMiB, diskSizeMiB  int
	timeout                                     time.Duration
	serialSendDelay                             time.Duration
	pins                                        repro.Pins
}

// Command is the kong grammar of the MSVM serial-check command. It is shared
// by "pouf msvm" and the standalone pouf-msvm binary.
type Command struct {
	cliconfig.Flags

	Image                  string        `name:"image" cfgpath:"path" help:"source disk image"`
	Firmware               string        `name:"firmware" cfgpath:"path" help:"ARM64 MSVM firmware with standard SMCCC conduit, or the pinned release with compatibility enabled"`
	ReleasedFirmwareCompat bool          `name:"released-firmware-compat" help:"use the digest-pinned released ARM64 MSVM firmware through legacy-control compatibility"`
	ExpectSerial           string        `name:"expect-serial" help:"literal serial marker to wait for"`
	FirmwareSerialConsole  bool          `name:"firmware-serial-console" help:"redirect firmware console to COM1 and publish ACPI SPCR"`
	SerialSendAfter        string        `name:"serial-send-after" help:"literal serial prompt before sending input"`
	SerialSend             string        `name:"serial-send" help:"literal bytes to send once after the serial prompt"`
	SerialSendDelay        time.Duration `name:"serial-send-delay" help:"delay after prompt before sending serial input (up to 1m)"`
	TempRoot               string        `name:"temp-root" cfgpath:"path" help:"directory for private temporary files"`
	UserData               string        `name:"user-data" cfgpath:"path" help:"optional Azure cloud-init user-data file"`
	SSHUser                string        `name:"ssh-user" default:"pouf" help:"guest admin user for provisioning verification"`
	VerifyProvisioning     bool          `name:"verify-provisioning" help:"verify Azure cloud-init and identity over authenticated SSH"`
	VerifyNetworkReopen    bool          `name:"verify-network-reopen" help:"cycle the Azure synthetic interface and verify fresh SSH and metadata"`
	VerifyGuestNetwork     bool          `name:"verify-guest-network" help:"after the serial marker, require an ICMP echo reply from the isolated guest"`
	VerifyAgentGoalState   bool          `name:"verify-agent-goal-state" help:"verify the Azure Linux Agent's legacy goal-state fallback"`
	VerifyKVPExchange      bool          `name:"verify-kvp-exchange" help:"verify Azure KVP set and delete with guest readback"`
	TimeSync               bool          `name:"time-sync" help:"offer the experimental Hyper-V time synchronization service"`
	VerifyStorageIO        bool          `name:"verify-storage-io" help:"verify direct root-filesystem write, flush and readback"`
	VerifyShutdown         bool          `name:"verify-shutdown" help:"request VMBus guest shutdown after provisioning and require guest power-off"`
	AssertCommand          clikit.List   `name:"assert-command" placeholder:"VALUE" help:"guest command to verify after provisioning; repeatable"`
	CPUs                   int           `name:"cpus" default:"1" help:"guest virtual CPUs (1-8; scheduled serially)"`
	MemoryMiB              int           `name:"memory-mib" default:"768" help:"guest memory in MiB (128-3072)"`
	DiskSizeMiB            int           `name:"disk-size-mib" help:"grow the disposable OS disk to this size in MiB"`
	ResourceDiskMiB        int           `name:"resource-disk-mib" help:"optional empty, disposable Azure resource disk in MiB (0-1048576)"`
	Seed                   string        `name:"seed" placeholder:"STRING" help:"derive the Azure VM ID from this seed unless --instance-id is set (1-256 bytes of text, used verbatim as an HMAC key); default: a random seed recorded in the result"`
	InstanceID             string        `name:"instance-id" help:"explicit Azure VM ID, a lowercase UUID (overrides --seed)"`
	Clock                  string        `name:"clock" placeholder:"RFC3339" help:"start the guest wall clock (firmware EFI time and time synchronization) at this time, for example 2026-11-30T00:00:00Z (whole seconds; guest time still advances)"`
	ImageSHA256            string        `name:"image-sha256" placeholder:"HEX" help:"required SHA-256 of the source image; a mismatch fails the run before the guest starts"`
	Timeout                time.Duration `name:"timeout" default:"5m" help:"overall boot deadline"`
}

// Run parses and executes the experimental MSVM serial-check command.
// Serial is written to stderr and a JSON result to stdout.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if ctx == nil || stdout == nil || stderr == nil {
		return errors.New("MSVM command requires context and output writers")
	}
	var cmd Command
	// The section of pouf-msvm in configuration files is "msvm". The schema is
	// partial: sections of other pouf commands are accepted but not checked.
	parser := &cliconfig.Parser{Prefix: "msvm"}
	kctx, _, err := parser.Parse(&cmd, stdout, stderr, args, kong.Name("pouf msvm"), kong.Description("Experimental Azure ARM64 serial boot and provisioning check."))
	if err != nil {
		return err
	}
	if kctx == nil {
		return nil // help was printed
	}
	return cmd.Execute(ctx, stdout, stderr)
}

// Execute validates the parsed command and runs it. Serial is written to
// stderr and a JSON result to stdout.
func (c *Command) Execute(ctx context.Context, stdout, stderr io.Writer) error {
	if ctx == nil || stdout == nil || stderr == nil {
		return errors.New("MSVM command requires context and output writers")
	}
	opts := options{
		image: c.Image, firmware: c.Firmware, marker: c.ExpectSerial, tempRoot: c.TempRoot, userData: c.UserData,
		serialSendAfter: c.SerialSendAfter, serialSend: c.SerialSend, sshUser: c.SSHUser,
		verifyProvisioning: c.VerifyProvisioning, verifyNetworkReopen: c.VerifyNetworkReopen, verifyGuestNetwork: c.VerifyGuestNetwork,
		verifyAgentGoalState: c.VerifyAgentGoalState, verifyKVPExchange: c.VerifyKVPExchange, verifyStorageIO: c.VerifyStorageIO,
		verifyShutdown: c.VerifyShutdown, timeSync: c.TimeSync, releasedFirmwareCompat: c.ReleasedFirmwareCompat, serialConsole: c.FirmwareSerialConsole,
		commands: c.AssertCommand, memory: c.MemoryMiB, cpus: c.CPUs, resourceDiskMiB: c.ResourceDiskMiB, diskSizeMiB: c.DiskSizeMiB,
		timeout: c.Timeout, serialSendDelay: c.SerialSendDelay,
	}
	if opts.image == "" || opts.firmware == "" || opts.marker == "" && !opts.verifyProvisioning || opts.timeout <= 0 {
		return errors.New("image, firmware, a serial marker or provisioning verification, and a positive timeout are required")
	}
	if len(opts.commands) > 0 && !opts.verifyProvisioning {
		return errors.New("assert-command requires provisioning verification")
	}
	if opts.verifyGuestNetwork && opts.marker == "" {
		return errors.New("verify-guest-network requires expect-serial")
	}
	if opts.verifyNetworkReopen && !opts.verifyProvisioning {
		return errors.New("verify-network-reopen requires provisioning verification")
	}
	if opts.verifyStorageIO && !opts.verifyProvisioning {
		return errors.New("verify-storage-io requires provisioning verification")
	}
	if opts.verifyShutdown && !opts.verifyProvisioning {
		return errors.New("verify-shutdown requires provisioning verification")
	}
	if opts.verifyKVPExchange && !opts.verifyProvisioning {
		return errors.New("verify-kvp-exchange requires provisioning verification")
	}
	if opts.verifyAgentGoalState && !opts.verifyProvisioning {
		return errors.New("verify-agent-goal-state requires provisioning verification")
	}
	pins, err := repro.Pins{Seed: c.Seed, InstanceID: c.InstanceID, Clock: c.Clock, ImageSHA256: c.ImageSHA256}.Normalize("azure")
	if err != nil {
		return err
	}
	opts.pins = pins
	if (opts.serialSendAfter == "") != (opts.serialSend == "") || len(opts.serialSendAfter) > 4096 || len(opts.serialSend) > 4096 || opts.serialSendDelay < 0 || opts.serialSendDelay > time.Minute || opts.serialSendDelay > 0 && opts.serialSend == "" {
		return errors.New("serial-send and serial-send-after must both be present and at most 4096 bytes; delay must be between zero and one minute")
	}
	ctx, cancel := context.WithTimeout(ctx, opts.timeout)
	defer cancel()
	result, err := boot(ctx, opts, stderr)
	if result != nil {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		if encodeErr := encoder.Encode(result); encodeErr != nil {
			err = errors.Join(err, encodeErr)
		}
	}
	return err
}
