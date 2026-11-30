// SPDX-License-Identifier: MIT OR Apache-2.0

package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/ssh"
	"pouf/internal/hyperv/vmbus"
	"pouf/internal/report"
)

var ErrVMBusVMStopped = errors.New("VMBus VM stopped")

const heartbeatClass = "57164f39-9115-4e78-ab55-382f3bd5422d"
const heartbeatInstance = "6f49a9ad-d928-4a19-9d99-7dd7786918ac"

type VMBusDevice struct {
	Instance string `json:"instance"`
	Class    string `json:"class"`
	Driver   string `json:"driver"`
}
type VMBusGuestEvidence struct {
	BootID     string        `json:"boot_id"`
	Kernel     string        `json:"kernel"`
	BusPresent bool          `json:"bus_present"`
	Devices    []VMBusDevice `json:"devices"`
	ProbeError string        `json:"probe_error,omitempty"`
}
type VMBusHostEvidence struct {
	ObservedAt time.Time               `json:"observed_at"`
	State      vmbus.HeartbeatSnapshot `json:"state"`
}
type VMBusEvidence struct {
	Error       string              `json:"error,omitempty"`
	BootID      string              `json:"boot_id"`
	GuestBefore *VMBusGuestEvidence `json:"guest_before,omitempty"`
	GuestAfter  *VMBusGuestEvidence `json:"guest_after,omitempty"`
	HostBefore  *VMBusHostEvidence  `json:"host_before,omitempty"`
	HostAfter   *VMBusHostEvidence  `json:"host_after,omitempty"`
}

// DecodeVMBusHeartbeat decodes the QOM property's JSON string, not an object,
// and requires the exact bounded schema produced by the pinned C archive.
func DecodeVMBusHeartbeat(raw json.RawMessage) (vmbus.HeartbeatSnapshot, error) {
	var state vmbus.HeartbeatSnapshot
	if len(raw) > 8192 {
		return state, fmt.Errorf("VMBus QOM response too large")
	}
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return state, fmt.Errorf("heartbeat-state must be a JSON string: %w", err)
	}
	if len(text) > 4096 {
		return state, fmt.Errorf("VMBus heartbeat state too large")
	}
	expected := map[string]bool{"State": true, "ChannelGeneration": true, "Negotiated": true, "Alive": true, "RequestsSent": true, "Replies": true, "LastSequence": true, "LastReply": true, "Deadline": true, "Error": true}
	dec := json.NewDecoder(bytes.NewBufferString(text))
	token, err := dec.Token()
	if err != nil || token != json.Delim('{') {
		return state, fmt.Errorf("invalid heartbeat state object")
	}
	for dec.More() {
		token, err = dec.Token()
		if err != nil {
			return state, err
		}
		key, ok := token.(string)
		if !ok || !expected[key] {
			return state, fmt.Errorf("unknown or duplicate heartbeat field %v", token)
		}
		delete(expected, key)
		var value json.RawMessage
		if err = dec.Decode(&value); err != nil {
			return state, err
		}
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return state, fmt.Errorf("null heartbeat field %s", key)
		}
	}
	if _, err = dec.Token(); err != nil {
		return state, err
	}
	if err = dec.Decode(new(any)); err != io.EOF {
		return state, fmt.Errorf("trailing heartbeat data")
	}
	if len(expected) != 0 {
		return state, fmt.Errorf("incomplete heartbeat state schema")
	}
	if err = json.Unmarshal([]byte(text), &state); err != nil {
		return state, err
	}
	return state, nil
}
func assessHeartbeat(s vmbus.HeartbeatSnapshot) (ready bool, err error) {
	if s.Error != "" || s.State == "failed" {
		return false, fmt.Errorf("native heartbeat service failed: %s", s.Error)
	}
	if s.State == "closed" {
		if s.ChannelGeneration == 0 && !s.Alive && !s.Negotiated && s.RequestsSent == 0 && s.Replies == 0 && s.LastSequence == 0 && s.LastReply.IsZero() && s.Deadline.IsZero() {
			return false, nil
		}
		return false, fmt.Errorf("inconsistent closed heartbeat state")
	}
	if s.ChannelGeneration == 0 || s.LastSequence != s.Replies || s.Replies > ^uint64(0)-2 ||
		s.Alive != (s.Replies > 0) || (s.Replies == 0) != s.LastReply.IsZero() ||
		(!s.LastReply.IsZero() && s.LastReply.Before(time.Unix(0, 0))) {
		return false, fmt.Errorf("inconsistent native heartbeat counters or generation")
	}
	switch s.State {
	case "opening":
		if !s.Negotiated && s.RequestsSent == 0 && s.Replies == 0 && s.Deadline.IsZero() {
			return false, nil
		}
	case "negotiating":
		if !s.Negotiated && s.RequestsSent == 1 && s.Replies == 0 && !s.Deadline.IsZero() {
			return false, nil
		}
	case "ready":
		if s.Negotiated && s.RequestsSent == s.Replies+1 && s.Deadline.IsZero() {
			return s.Alive, nil
		}
	case "waiting":
		if s.Negotiated && s.RequestsSent == s.Replies+2 && !s.Deadline.IsZero() && (s.LastReply.IsZero() || s.Deadline.After(s.LastReply)) {
			return s.Alive, nil
		}
	}
	return false, fmt.Errorf("unsupported or inconsistent native heartbeat phase")
}
func assessVMBusGuest(g VMBusGuestEvidence, boot string) (report.Status, bool, string) {
	if g.ProbeError != "" || !bootIDPattern.MatchString(g.BootID) {
		return report.Inconclusive, true, "Native VMBus evidence is unavailable."
	}
	if g.BootID != boot || !bootIDPattern.MatchString(boot) {
		return report.Failed, true, "Guest boot changed during VMBus verification."
	}
	if !g.BusPresent {
		return report.Unsupported, true, "The authenticated guest has no native VMBus bus."
	}
	if len(g.Devices) == 0 {
		return report.Inconclusive, false, "Waiting for the native heartbeat device."
	}
	if len(g.Devices) != 1 || g.Devices[0].Class != heartbeatClass || g.Devices[0].Instance != heartbeatInstance {
		return report.Failed, true, "Guest device identity does not match the configured heartbeat offer."
	}
	if g.Devices[0].Driver != "hv_utils" {
		return report.Unsupported, true, "The heartbeat device is not bound to the native hv_utils driver."
	}
	return report.Passed, true, "Authenticated guest reports the configured VMBus device bound to hv_utils."
}
func heartbeatProgress(first, last vmbus.HeartbeatSnapshot) error {
	if last.ChannelGeneration != first.ChannelGeneration {
		return fmt.Errorf("VMBus channel reopened during verification")
	}
	if last.Replies < first.Replies || last.RequestsSent < first.RequestsSent || last.LastSequence < first.LastSequence || last.LastReply.Before(first.LastReply) {
		return fmt.Errorf("native heartbeat evidence regressed")
	}
	if last.Replies == first.Replies {
		return nil
	}
	if !last.LastReply.After(first.LastReply) || last.LastSequence-first.LastSequence != last.Replies-first.Replies {
		return fmt.Errorf("heartbeat reply progression is inconsistent")
	}
	return nil
}
func observeVMBus(ctx context.Context, opts Options, boot string, probe func(context.Context) (VMBusGuestEvidence, error), interval time.Duration) (e *VMBusEvidence, checks []report.Check, err error) {
	e = &VMBusEvidence{BootID: boot}
	add := func(name string, status report.Status, detail string) {
		checks = append(checks, report.Check{Name: name, Status: status, Required: true, Detail: detail})
	}
	save := func() error {
		raw, err := json.MarshalIndent(e, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(opts.Directory, "vmbus-heartbeat-evidence.json"), append(raw, '\n'), 0600)
	}
	defer func() {
		if err != nil {
			e.Error = err.Error()
		}
		if saveErr := save(); saveErr != nil {
			add("vmbus-evidence", report.Inconclusive, "Could not retain native heartbeat evidence.")
			err = errors.Join(err, saveErr)
		}
	}()
	if opts.ReadVMBus == nil {
		add("vmbus-heartbeat", report.Unsupported, "Native QMP heartbeat reader is unavailable.")
		return e, checks, fmt.Errorf("missing VMBus host reader")
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			add("vmbus-heartbeat", report.Inconclusive, "Native heartbeat verification was canceled before fresh guest replies were established.")
			return e, checks, ctx.Err()
		}
		g, probeErr := probe(ctx)
		if probeErr != nil {
			add("vmbus-native-driver", report.Inconclusive, "Could not read authenticated native driver evidence.")
			return e, checks, probeErr
		}
		status, done, detail := assessVMBusGuest(g, boot)
		if e.GuestBefore == nil {
			copy := g
			e.GuestBefore = &copy
		}
		if status != report.Passed {
			if done {
				add("vmbus-native-driver", status, detail)
				return e, checks, fmt.Errorf("%s", detail)
			}
		} else {
			host, hostErr := opts.ReadVMBus(ctx)
			if hostErr != nil {
				status := report.Inconclusive
				if errors.Is(hostErr, ErrVMBusVMStopped) {
					status = report.Failed
				}
				add("vmbus-heartbeat", status, "Native QMP heartbeat state could not be read; see retained evidence.")
				return e, checks, hostErr
			}
			e.HostAfter = &host
			ready, hostErr := assessHeartbeat(host.State)
			if hostErr != nil {
				add("vmbus-heartbeat", report.Failed, hostErr.Error())
				return e, checks, hostErr
			}
			if ready {
				if e.HostBefore == nil {
					copy := host
					e.HostBefore = &copy
					copyGuest := g
					e.GuestBefore = &copyGuest
				} else {
					if hostErr = heartbeatProgress(e.HostBefore.State, host.State); hostErr != nil {
						add("vmbus-heartbeat", report.Failed, hostErr.Error())
						return e, checks, hostErr
					}
					if host.State.Replies > e.HostBefore.State.Replies {
						after, afterErr := probe(ctx)
						e.GuestAfter = &after
						if afterErr != nil {
							add("vmbus-native-driver", report.Inconclusive, "Could not confirm the guest boot and driver after heartbeat progression.")
							return e, checks, afterErr
						}
						status, _, detail = assessVMBusGuest(after, boot)
						if status != report.Passed {
							add("vmbus-native-driver", status, detail)
							return e, checks, fmt.Errorf("%s", detail)
						}
						final, finalErr := opts.ReadVMBus(ctx)
						if finalErr != nil {
							status := report.Inconclusive
							if errors.Is(finalErr, ErrVMBusVMStopped) {
								status = report.Failed
							}
							add("vmbus-heartbeat", status, "Could not confirm a running native heartbeat service after the final guest probe.")
							return e, checks, finalErr
						}
						e.HostAfter = &final
						finalReady, finalErr := assessHeartbeat(final.State)
						if finalErr == nil {
							finalErr = heartbeatProgress(host.State, final.State)
						}
						if finalErr != nil || !finalReady {
							if finalErr == nil {
								finalErr = fmt.Errorf("native heartbeat readiness lost after the final guest probe")
							}
							add("vmbus-heartbeat", report.Failed, finalErr.Error())
							return e, checks, finalErr
						}
						add("vmbus-native-driver", report.Passed, "The same authenticated boot reports the configured heartbeat device bound to hv_utils before and after observation.")
						add("vmbus-heartbeat", report.Passed, "QMP observed advancing native guest heartbeat replies in one channel generation while the VM was running.")
						return e, checks, nil
					}
				}
			} else if e.HostBefore != nil {
				add("vmbus-heartbeat", report.Failed, "The native heartbeat service lost readiness during observation.")
				return e, checks, fmt.Errorf("VMBus heartbeat readiness was lost")
			}
		}
		if err = save(); err != nil {
			add("vmbus-evidence", report.Inconclusive, "Could not save partial VMBus evidence.")
			return e, checks, err
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}
func verifyVMBus(ctx context.Context, client *ssh.Client, opts Options, boot string) (*VMBusEvidence, []report.Check, error) {
	probe := func(ctx context.Context) (VMBusGuestEvidence, error) {
		data, _, err := command(ctx, client, rootPythonCommand(vmbusProbe))
		if err != nil {
			return VMBusGuestEvidence{}, err
		}
		var g VMBusGuestEvidence
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err = dec.Decode(&g); err != nil {
			return g, err
		}
		if err = dec.Decode(new(any)); err != io.EOF {
			return g, fmt.Errorf("trailing VMBus guest evidence")
		}
		if len(g.Devices) > 64 {
			return g, fmt.Errorf("too many VMBus devices")
		}
		return g, nil
	}
	return observeVMBus(ctx, opts, boot, probe, 250*time.Millisecond)
}
func rootPythonCommand(script string) string {
	return "if [ \"$(id -u)\" -eq 0 ]; then exec python3 -c " + quote(script) + "; else exec sudo -n python3 -c " + quote(script) + "; fi"
}

const vmbusProbe = `# POUF_VMBUS_PROBE
import json, pathlib, platform, uuid
def text(path):
    try: return pathlib.Path(path).read_text()[:1024].strip()
    except (FileNotFoundError, PermissionError): return ""
def guid(value):
    try: return str(uuid.UUID(value.strip("{}")))
    except ValueError: return ""
root = pathlib.Path("/sys/bus/vmbus/devices")
devices = []
error = ""
if root.is_dir():
    entries = list(root.iterdir())
    if len(entries) > 64:
        error = "VMBus device enumeration exceeds limit"
    else:
        for device in sorted(entries):
            instance = guid(text(device / "device_id"))
            kind = guid(text(device / "class_id"))
            if kind == "57164f39-9115-4e78-ab55-382f3bd5422d" or instance == "6f49a9ad-d928-4a19-9d99-7dd7786918ac":
                driver = device / "driver"
                devices.append({"instance": instance, "class": kind, "driver": driver.resolve().name if driver.is_symlink() else ""})
print(json.dumps({"boot_id": text("/proc/sys/kernel/random/boot_id"), "kernel": platform.release()[:256], "bus_present": root.is_dir(), "devices": devices, "probe_error": error}))
`
