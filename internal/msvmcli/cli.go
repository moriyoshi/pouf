// Package msvmcli implements the experimental Azure ARM64 serial boot check.
package msvmcli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"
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
	commands                                    stringList
	memory, cpus, resourceDiskMiB, diskSizeMiB  int
	timeout                                     time.Duration
	serialSendDelay                             time.Duration
}

type stringList []string

func (s *stringList) String() string     { return "" }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

// Run parses and executes the experimental MSVM serial-check command.
// Serial is written to stderr and a JSON result to stdout.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if ctx == nil || stdout == nil || stderr == nil {
		return errors.New("MSVM command requires context and output writers")
	}
	fs := flag.NewFlagSet("pouf msvm", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opts options
	fs.StringVar(&opts.image, "image", "", "source disk image")
	fs.StringVar(&opts.firmware, "firmware", "", "ARM64 MSVM firmware with standard SMCCC conduit, or the pinned release with compatibility enabled")
	fs.BoolVar(&opts.releasedFirmwareCompat, "released-firmware-compat", false, "use the digest-pinned released ARM64 MSVM firmware through legacy-control compatibility")
	fs.StringVar(&opts.marker, "expect-serial", "", "literal serial marker to wait for")
	fs.BoolVar(&opts.serialConsole, "firmware-serial-console", false, "redirect firmware console to COM1 and publish ACPI SPCR")
	fs.StringVar(&opts.serialSendAfter, "serial-send-after", "", "literal serial prompt before sending input")
	fs.StringVar(&opts.serialSend, "serial-send", "", "literal bytes to send once after the serial prompt")
	fs.DurationVar(&opts.serialSendDelay, "serial-send-delay", 0, "delay after prompt before sending serial input (up to 1m)")
	fs.StringVar(&opts.tempRoot, "temp-root", "", "directory for private temporary files")
	fs.StringVar(&opts.userData, "user-data", "", "optional Azure cloud-init user-data file")
	fs.StringVar(&opts.sshUser, "ssh-user", "pouf", "guest admin user for provisioning verification")
	fs.BoolVar(&opts.verifyProvisioning, "verify-provisioning", false, "verify Azure cloud-init and identity over authenticated SSH")
	fs.BoolVar(&opts.verifyNetworkReopen, "verify-network-reopen", false, "cycle the Azure synthetic interface and verify fresh SSH and metadata")
	fs.BoolVar(&opts.verifyGuestNetwork, "verify-guest-network", false, "after the serial marker, require an ICMP echo reply from the isolated guest")
	fs.BoolVar(&opts.verifyAgentGoalState, "verify-agent-goal-state", false, "verify the Azure Linux Agent's legacy goal-state fallback")
	fs.BoolVar(&opts.verifyKVPExchange, "verify-kvp-exchange", false, "verify Azure KVP set and delete with guest readback")
	fs.BoolVar(&opts.timeSync, "time-sync", false, "offer the experimental Hyper-V time synchronization service")
	fs.BoolVar(&opts.verifyStorageIO, "verify-storage-io", false, "verify direct root-filesystem write, flush and readback")
	fs.BoolVar(&opts.verifyShutdown, "verify-shutdown", false, "request VMBus guest shutdown after provisioning and require guest power-off")
	fs.Var(&opts.commands, "assert-command", "guest command to verify after provisioning; repeatable")
	fs.IntVar(&opts.cpus, "cpus", 1, "guest virtual CPUs (1-8; scheduled serially)")
	fs.IntVar(&opts.memory, "memory-mib", 768, "guest memory in MiB (128-3072)")
	fs.IntVar(&opts.diskSizeMiB, "disk-size-mib", 0, "grow the disposable OS disk to this size in MiB")
	fs.IntVar(&opts.resourceDiskMiB, "resource-disk-mib", 0, "optional empty, disposable Azure resource disk in MiB (0-1048576)")
	fs.DurationVar(&opts.timeout, "timeout", 5*time.Minute, "overall boot deadline")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 || opts.image == "" || opts.firmware == "" || opts.marker == "" && !opts.verifyProvisioning || opts.timeout <= 0 {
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
