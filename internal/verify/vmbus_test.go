// SPDX-License-Identifier: MIT OR Apache-2.0

package verify

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pouf/internal/hyperv/vmbus"
	"pouf/internal/report"
)

func nativeGuest() VMBusGuestEvidence {
	return VMBusGuestEvidence{BootID: startupBootID, Kernel: "6.1", BusPresent: true, Devices: []VMBusDevice{{Instance: heartbeatInstance, Class: heartbeatClass, Driver: "hv_utils"}}}
}
func nativeHost(replies uint64) vmbus.HeartbeatSnapshot {
	return vmbus.HeartbeatSnapshot{State: "ready", ChannelGeneration: 1, Negotiated: true, Alive: true, RequestsSent: replies + 1, Replies: replies, LastSequence: replies, LastReply: time.Unix(0, int64(replies)*int64(time.Second))}
}
func qomState(t *testing.T, s vmbus.HeartbeatSnapshot) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	return out
}
func TestNativeHeartbeatSchemaAndStateValidation(t *testing.T) {
	state := nativeHost(1)
	parsed, err := DecodeVMBusHeartbeat(qomState(t, state))
	if err != nil || parsed != state {
		t.Fatal(parsed, err)
	}
	raw, _ := json.Marshal(state)
	for _, text := range []string{string(raw), `null`, `"{}"`, `"invalid"`, `"[]"`} {
		if _, err := DecodeVMBusHeartbeat([]byte(text)); err == nil {
			t.Fatalf("accepted invalid QOM %s", text)
		}
	}
	for _, change := range []func(string) string{
		func(s string) string { return strings.Replace(s, `"Alive":true`, `"Alive":false,"Alive":true`, 1) },
		func(s string) string { return strings.TrimSuffix(s, "}") + `,"FutureField":true}` },
		func(s string) string { return s + `{}` },
		func(s string) string { return strings.Replace(s, `"Negotiated":true,`, "", 1) },
	} {
		text := change(string(raw))
		qom, _ := json.Marshal(text)
		if _, err := DecodeVMBusHeartbeat(qom); err == nil {
			t.Fatal("accepted duplicate/unknown/missing/trailing state", text)
		}
	}
	if _, err := DecodeVMBusHeartbeat(make([]byte, 8193)); err == nil {
		t.Fatal("oversized state accepted")
	}
	for _, change := range []func(*vmbus.HeartbeatSnapshot){
		func(s *vmbus.HeartbeatSnapshot) { s.Alive = false },
		func(s *vmbus.HeartbeatSnapshot) { s.Negotiated = false },
		func(s *vmbus.HeartbeatSnapshot) { s.ChannelGeneration = 0 },
		func(s *vmbus.HeartbeatSnapshot) { s.LastSequence++ },
		func(s *vmbus.HeartbeatSnapshot) { s.RequestsSent++ },
		func(s *vmbus.HeartbeatSnapshot) { s.State = "pretend" },
		func(s *vmbus.HeartbeatSnapshot) { s.LastReply = time.Time{} },
		func(s *vmbus.HeartbeatSnapshot) { s.Error = "native failure" },
	} {
		bad := state
		change(&bad)
		if _, err := assessHeartbeat(bad); err == nil {
			t.Fatalf("accepted inconsistent heartbeat %+v", bad)
		}
	}
	for _, phase := range []vmbus.HeartbeatSnapshot{
		{State: "closed"},
		{State: "opening", ChannelGeneration: 1},
		{State: "negotiating", ChannelGeneration: 1, RequestsSent: 1, Deadline: time.Unix(1, 0)},
		{State: "ready", ChannelGeneration: 1, Negotiated: true, RequestsSent: 1},
		{State: "waiting", ChannelGeneration: 1, Negotiated: true, RequestsSent: 2, Deadline: time.Unix(1, 0)},
	} {
		ready, err := assessHeartbeat(phase)
		if ready || err != nil {
			t.Fatalf("invalid pending state assessment %+v %v", phase, err)
		}
	}
}
func TestNativeVMBusObservationRequiresFreshRepliesAndMatchingGuest(t *testing.T) {
	cases := []struct {
		name   string
		status report.Status
		check  string
	}{
		{"success", report.Passed, "vmbus-heartbeat"},
		{"static", report.Inconclusive, "vmbus-heartbeat"},
		{"no-bus", report.Unsupported, "vmbus-native-driver"},
		{"wrong-driver", report.Unsupported, "vmbus-native-driver"},
		{"wrong-instance", report.Failed, "vmbus-native-driver"},
		{"boot-changed", report.Failed, "vmbus-native-driver"},
		{"generation-changed", report.Failed, "vmbus-heartbeat"},
		{"counter-regressed", report.Failed, "vmbus-heartbeat"},
		{"clock-regressed", report.Failed, "vmbus-heartbeat"},
		{"backend-failed", report.Failed, "vmbus-heartbeat"},
		{"stopped", report.Failed, "vmbus-heartbeat"},
		{"final-stopped", report.Failed, "vmbus-heartbeat"},
		{"read-error", report.Inconclusive, "vmbus-heartbeat"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			reads, probes := 0, 0
			opts := Options{Directory: t.TempDir(), ReadVMBus: func(context.Context) (VMBusHostEvidence, error) {
				reads++
				if tc.name == "final-stopped" && reads >= 3 {
					return VMBusHostEvidence{}, ErrVMBusVMStopped
				}
				s := nativeHost(1)
				if reads > 1 && tc.name != "static" {
					s = nativeHost(2)
				}
				if reads > 1 {
					switch tc.name {
					case "generation-changed":
						s.ChannelGeneration = 2
					case "counter-regressed":
						s = nativeHost(0)
						s.Alive = false
						s.LastReply = time.Time{}
					case "clock-regressed":
						s.LastReply = time.Unix(0, 1)
					case "backend-failed":
						s.State = "failed"
						s.Error = "bad response"
						s.Alive = false
					case "stopped":
						return VMBusHostEvidence{}, ErrVMBusVMStopped
					case "read-error":
						return VMBusHostEvidence{}, errors.New("QMP unavailable")
					}
				}
				return VMBusHostEvidence{ObservedAt: time.Now().UTC(), State: s}, nil
			}}
			probe := func(context.Context) (VMBusGuestEvidence, error) {
				probes++
				g := nativeGuest()
				switch tc.name {
				case "no-bus":
					g.BusPresent = false
				case "wrong-driver":
					g.Devices[0].Driver = "virtio"
				case "wrong-instance":
					g.Devices[0].Instance = startupBootID
				case "boot-changed":
					if probes > 2 {
						g.BootID = "00000000-0000-4000-8000-000000000002"
					}
				}
				return g, nil
			}
			evidence, checks, err := observeVMBus(ctx, opts, startupBootID, probe, time.Millisecond)
			if (err == nil) != (tc.status == report.Passed) {
				t.Fatalf("error %v checks %+v", err, checks)
			}
			found := false
			for _, check := range checks {
				if check.Name == tc.check && check.Status == tc.status && check.Required {
					found = true
				}
			}
			if !found {
				t.Fatalf("missing required %s %s: %+v", tc.check, tc.status, checks)
			}
			if evidence == nil {
				t.Fatal("missing partial evidence")
			}
			raw, readErr := os.ReadFile(filepath.Join(opts.Directory, "vmbus-heartbeat-evidence.json"))
			if readErr != nil {
				t.Fatal(readErr)
			}
			if strings.Contains(string(raw), "authorized_keys") {
				t.Fatal("unexpected private guest data")
			}
			if tc.name == "success" && (evidence.GuestAfter == nil || evidence.HostAfter.State.Replies <= evidence.HostBefore.State.Replies) {
				t.Fatal("no combined fresh proof")
			}
		})
	}
}
func TestNativeVMBusProbeReadsDriverBindingAndCanonicalGUIDs(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	root := t.TempDir()
	device := filepath.Join(root, "{"+strings.ToUpper(heartbeatInstance)+"}")
	if err := os.Mkdir(device, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(device, "class_id"), []byte("{"+strings.ToUpper(heartbeatClass)+"}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(device, "device_id"), []byte("{"+strings.ToUpper(heartbeatInstance)+"}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	driver := filepath.Join(t.TempDir(), "hv_utils")
	if err := os.Mkdir(driver, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(driver, filepath.Join(device, "driver")); err != nil {
		t.Fatal(err)
	}
	boot := filepath.Join(t.TempDir(), "boot-id")
	os.WriteFile(boot, []byte(startupBootID), 0600)
	script := strings.ReplaceAll(vmbusProbe, "/sys/bus/vmbus/devices", root)
	script = strings.ReplaceAll(script, "/proc/sys/kernel/random/boot_id", boot)
	raw, err := exec.Command(python, "-c", script).CombinedOutput()
	if err != nil {
		t.Fatal(err, string(raw))
	}
	var g VMBusGuestEvidence
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	status, done, detail := assessVMBusGuest(g, startupBootID)
	if status != report.Passed || !done {
		t.Fatal(g, detail)
	}
}
func TestHeartbeatProgressRejectsReplay(t *testing.T) {
	first := nativeHost(2)
	for _, last := range []vmbus.HeartbeatSnapshot{nativeHost(1), func() vmbus.HeartbeatSnapshot { s := nativeHost(3); s.ChannelGeneration = 2; return s }(), func() vmbus.HeartbeatSnapshot { s := nativeHost(3); s.LastReply = first.LastReply; return s }()} {
		if err := heartbeatProgress(first, last); err == nil {
			t.Fatal("stale/inconsistent proof accepted")
		}
	}
}

func FuzzNativeHeartbeatState(f *testing.F) {
	valid, _ := json.Marshal(nativeHost(1))
	encoded, _ := json.Marshal(string(valid))
	f.Add([]byte(encoded))
	f.Add([]byte("\"{}\""))
	f.Add([]byte("null"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		state, err := DecodeVMBusHeartbeat(raw)
		if err == nil {
			_, _ = assessHeartbeat(state)
		}
	})
}
