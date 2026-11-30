// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"time"

	"pouf/internal/image"
	"pouf/internal/report"
	"pouf/internal/verify"
)

func validateVMBusPlatform(c Config, hostOS, hostArch string) error {
	if !c.VerifyVMBusHeartbeat {
		return nil
	}
	if hostOS != "linux" || hostArch != "amd64" || c.Arch != "amd64" || c.Accel != "kvm" {
		return fmt.Errorf("--verify-vmbus-heartbeat requires Linux/amd64 with matching amd64 guests and KVM")
	}
	return nil
}

var pinnedQEMU = regexp.MustCompile(`(?m)^QEMU emulator version 8\.2\.2(?:[ (\r\n]|$)`)
var deviceName = regexp.MustCompile(`(?m)^name "([^"]+)"`)

type vmbusBackend struct {
	Binary  string   `json:"binary"`
	SHA256  string   `json:"sha256"`
	Version string   `json:"version"`
	Devices []string `json:"devices"`
}

// queryBinary bounds output and time even for an explicitly selected executable.
func queryBinary(ctx context.Context, path string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var out bytes.Buffer
	limited := &cappedWriter{w: &out, remaining: 256 * 1024}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.WaitDelay = time.Second
	cmd.Stdout = limited
	cmd.Stderr = limited
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("QEMU capability query: %w: %.512s", err, out.String())
	}
	if limited.remaining == 0 {
		return nil, fmt.Errorf("QEMU capability output exceeds 256 KiB")
	}
	return out.Bytes(), nil
}
func checkVMBusBackend(ctx context.Context, binary, version string, r *report.Report) error {
	evidence := vmbusBackend{Binary: binary, Version: version}
	unsupported := func(detail string) error {
		r.Add("vmbus-backend", report.Unsupported, true, detail)
		return fmt.Errorf("%s", detail)
	}
	if !pinnedQEMU.MatchString(version) {
		return unsupported("VMBus heartbeat requires the pinned QEMU 8.2.2 extension build.")
	}
	output, err := queryBinary(ctx, binary, "-device", "help")
	if err != nil {
		r.Add("vmbus-backend", report.Inconclusive, true, "Could not query the selected QEMU device capabilities.")
		return err
	}
	found := map[string]bool{}
	for _, match := range deviceName.FindAllSubmatch(output, -1) {
		found[string(match[1])] = true
	}
	for _, name := range []string{"vmbus-bridge", "pouf-hv-heartbeat"} {
		if !found[name] {
			return unsupported("Selected QEMU does not advertise required device " + name + "; no virtio fallback is permitted.")
		}
		evidence.Devices = append(evidence.Devices, name)
	}
	digestCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	evidence.SHA256, err = image.Digest(digestCtx, binary)
	cancel()
	if err != nil {
		r.Add("vmbus-backend", report.Inconclusive, true, "Could not fingerprint the selected QEMU executable.")
		return err
	}
	raw, err := json.MarshalIndent(evidence, "", "  ")
	if err != nil {
		return err
	}
	if err = saveNativeEvidence(r.Directory, "vmbus-backend.json", raw); err != nil {
		return err
	}
	r.VMBusBackendEvidence = "vmbus-backend.json"
	r.Add("vmbus-backend", report.Passed, true, "Pinned QEMU advertises the native bridge and Go heartbeat device; guest behavior is verified separately.")
	return nil
}

func readVMBusHost(ctx context.Context, q *QMP) (verify.VMBusHostEvidence, error) {
	raw, err := q.Execute(ctx, "query-status")
	if err != nil {
		return verify.VMBusHostEvidence{}, err
	}
	var status struct {
		Running bool   `json:"running"`
		Status  string `json:"status"`
	}
	if err = json.Unmarshal(raw, &status); err != nil {
		return verify.VMBusHostEvidence{}, err
	}
	if !status.Running || status.Status != "running" {
		return verify.VMBusHostEvidence{}, fmt.Errorf("%w: %s", verify.ErrVMBusVMStopped, status.Status)
	}
	raw, err = q.ExecuteArgs(ctx, "qom-get", map[string]any{"path": "/machine/peripheral/pouf-heartbeat", "property": "heartbeat-state"})
	if err != nil {
		return verify.VMBusHostEvidence{}, err
	}
	snapshot, err := verify.DecodeVMBusHeartbeat(raw)
	if err != nil {
		return verify.VMBusHostEvidence{}, err
	}
	return verify.VMBusHostEvidence{ObservedAt: time.Now().UTC(), State: snapshot}, nil
}

// absoluteBinary avoids reinterpreting a relative executable after cmd.Dir
// changes to the private QEMU socket directory.
func absoluteBinary(path string) (string, error) {
	resolved, err := exec.LookPath(path)
	if err != nil {
		return "", err
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(resolved)
}
func nativeDeviceArgs() []string {
	return []string{"-device", "vmbus-bridge,id=pouf-vmbus", "-device", "pouf-hv-heartbeat,id=pouf-heartbeat,bus=vmbus"}
}

func saveNativeEvidence(dir, name string, data []byte) error {
	return os.WriteFile(filepath.Join(dir, name), append(data, '\n'), 0600)
}
