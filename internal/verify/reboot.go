// SPDX-License-Identifier: MIT OR Apache-2.0

package verify

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"pouf/internal/report"
)

var ErrHostKeyChanged = errors.New("guest SSH host key changed")

// ErrKeyNotUsed reports a guest SSH server that authenticated the session
// without the public-key method, such as one accepting "none" authentication.
// It is a guest image defect, never evidence of key delivery.
var ErrKeyNotUsed = errors.New("guest SSH server authenticated without the ephemeral public key")

// sshAuthDefect reports connection errors that are guest defects rather than
// transient reachability failures.
func sshAuthDefect(err error) bool {
	return errors.Is(err, ErrHostKeyChanged) || errors.Is(err, ErrKeyNotUsed)
}

var bootIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Verify checks the initial boot and, when requested, one graceful reboot of
// the same VM. No disks, metadata identity, firmware state, or keys are reset.
func Verify(ctx context.Context, opts Options) (Result, error) {
	first, err := verifyBoot(ctx, opts)
	initialBootID := ""
	if first.GuestAgentEvidence != nil {
		initialBootID = first.GuestAgentEvidence.BootID
		first.Boots = append(first.Boots, report.Boot{Name: "initial", BootID: first.GuestAgentEvidence.BootID, Evidence: "guest-agent-evidence.json", SSHHostKeyFingerprint: first.HostKeyFingerprint})
	} else if first.Evidence != nil {
		initialBootID = first.Evidence.BootID
		first.Boots = append(first.Boots, report.Boot{Name: "initial", BootID: first.Evidence.BootID, Evidence: "guest-evidence.json", SSHHostKeyFingerprint: first.HostKeyFingerprint})
	}
	if err == nil && opts.Poweroff {
		shutdown := opts
		shutdown.ExpectedHostKeyFingerprint = first.HostKeyFingerprint
		err = requestPower(ctx, shutdown, "/sbin/poweroff")
		status := report.Passed
		detail := "Guest poweroff requested through the authenticated connection; the runner must still observe normal QEMU exit."
		if err != nil {
			status = report.Inconclusive
			if sshAuthDefect(err) {
				status = report.Failed
			}
			detail = err.Error()
		}
		first.add("poweroff-request", status, detail)
	}
	if err != nil || !opts.Reboot {
		return first, err
	}
	if !bootIDPattern.MatchString(initialBootID) {
		first.add("reboot-boot-id", report.Inconclusive, "Initial kernel boot ID is unavailable.")
		return first, errors.New("cannot verify reboot without an initial kernel boot ID")
	}
	transition := opts
	transition.ExpectedHostKeyFingerprint = first.HostKeyFingerprint
	if err := requestReboot(ctx, transition); err != nil {
		status := report.Inconclusive
		var exit *ssh.ExitError
		if errors.As(err, &exit) || sshAuthDefect(err) {
			status = report.Failed
		}
		first.add("reboot-request", status, "Could not request a graceful guest reboot: "+err.Error())
		return first, err
	}
	first.add("reboot-request", report.Passed, "Graceful reboot requested through the authenticated guest connection.")
	freshID, err := waitFreshBoot(ctx, transition, initialBootID)
	if err != nil {
		status := report.Inconclusive
		if sshAuthDefect(err) {
			status = report.Failed
		}
		first.add("reboot-boot-id", status, "A new authenticated boot was not established; see reboot-transition.log.")
		return first, err
	}
	first.add("reboot-boot-id", report.Passed, "Authenticated guest reports a different kernel boot ID.")
	after := transition
	after.ExpectedBootID = freshID
	after.Directory = filepath.Join(opts.Directory, "reboot")
	after.Reboot = false
	if err := os.Mkdir(after.Directory, 0700); err != nil {
		first.add("reboot-evidence", report.Inconclusive, "Cannot create reboot evidence directory.")
		return first, err
	}
	second, err := verifyBoot(ctx, after)
	first.RebootEvidence = second.Evidence
	first.RebootGuestAgentEvidence = second.GuestAgentEvidence
	first.RebootStartupScriptEvidence = second.StartupScriptEvidence
	for _, check := range second.Checks {
		if opts.OnVerifiedCheck == "" || check.Name != opts.OnVerifiedCheck {
			check.Name = "reboot-" + check.Name
		}
		first.Checks = append(first.Checks, check)
	}
	if second.GuestAgentEvidence != nil {
		first.Boots = append(first.Boots, report.Boot{Name: "reboot", BootID: second.GuestAgentEvidence.BootID, Evidence: "reboot/guest-agent-evidence.json", SSHHostKeyFingerprint: second.HostKeyFingerprint})
	} else if second.Evidence != nil {
		first.Boots = append(first.Boots, report.Boot{Name: "reboot", BootID: second.Evidence.BootID, Evidence: "reboot/guest-evidence.json", SSHHostKeyFingerprint: second.HostKeyFingerprint})
	}
	return first, err
}

func requestReboot(ctx context.Context, opts Options) error {
	return requestPower(ctx, opts, "/sbin/reboot")
}

// action is selected by the verifier, never from user input.
func requestPower(ctx context.Context, opts Options, action string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	client, _, err := connect(ctx, opts)
	if err != nil {
		return err
	}
	defer client.Close()
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()
	_, stderr, err := command(ctx, client, "if [ \"$(id -u)\" -eq 0 ]; then exec "+action+"; else exec sudo -n "+action+"; fi")
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil {
		return nil
	}
	var exit *ssh.ExitError
	if errors.As(err, &exit) {
		return fmt.Errorf("guest rejected power action: %w: %s", err, strings.TrimSpace(string(stderr)))
	}
	// The guest can close SSH before an exit status reaches us. This is only a
	// request, never power-transition proof: the caller must observe it separately.
	return nil
}

func waitFreshBoot(ctx context.Context, opts Options, oldID string) (string, error) {
	log, err := os.OpenFile(filepath.Join(opts.Directory, "reboot-transition.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	defer log.Close()
	fmt.Fprintln(log, "Waiting for a new boot ID while preserving the authenticated SSH host key.")
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var lastErr error
	for {
		if err := ctx.Err(); err != nil {
			fmt.Fprintln(log, "Last reconnect error:", lastErr)
			return "", err
		}
		callCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		client, _, connectErr := connect(callCtx, opts)
		if sshAuthDefect(connectErr) {
			cancel()
			return "", connectErr
		}
		if connectErr == nil {
			stop := context.AfterFunc(callCtx, func() { _ = client.Close() })
			output, _, readErr := command(callCtx, client, "cat /proc/sys/kernel/random/boot_id")
			_ = client.Close()
			stop()
			id := strings.TrimSpace(string(output))
			if readErr == nil && bootIDPattern.MatchString(id) && id != oldID {
				cancel()
				fmt.Fprintln(log, "New authenticated kernel boot ID:", id)
				return id, nil
			}
			lastErr = readErr
			if readErr == nil {
				lastErr = errors.New("guest is still on the initial boot or returned an invalid boot ID")
			}
		} else {
			lastErr = connectErr
		}
		cancel()
		select {
		case <-ctx.Done():
			fmt.Fprintln(log, "Last reconnect error:", lastErr)
			return "", ctx.Err()
		case <-ticker.C:
		}
	}
}
