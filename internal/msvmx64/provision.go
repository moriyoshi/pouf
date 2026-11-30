// SPDX-License-Identifier: MIT OR Apache-2.0

package msvmx64

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"pouf/internal/network"
	"pouf/internal/provider/azure"
	"pouf/internal/report"
	"pouf/internal/verify"
)

type ProvisioningResult struct {
	Verified             bool             `json:"verified"`
	HostKeyFingerprint   string           `json:"ssh_host_key_fingerprint,omitempty"`
	Evidence             *verify.Evidence `json:"guest_evidence,omitempty"`
	Checks               []report.Check   `json:"checks,omitempty"`
	Error                string           `json:"error,omitempty"`
	Diagnostics          string           `json:"diagnostics,omitempty"`
	DiagnosticsTruncated bool             `json:"diagnostics_truncated,omitempty"`
}

type provisioningOutcome struct {
	value verify.Result
	err   error
}

// Host-side Azure readiness is separate from authenticated guest evidence.
func waitAzureProvisioning(ctx context.Context, fabric func() azure.FabricSnapshot, snapshot func() network.Snapshot) error {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		f, n := fabric(), snapshot()
		if f.LastState == "Ready" && n.DHCPACKs > 0 && n.MetadataRequests > 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("Azure fabric or guest network readiness not observed (fabric state %q, DHCP ACKs %d, metadata requests %d): %w", f.LastState, n.DHCPACKs, n.MetadataRequests, ctx.Err())
		case <-ticker.C:
		}
	}
}

func makeProvisioningResult(value verify.Result, failure error, dir string) *ProvisioningResult {
	clean := func(s string) string {
		s = strings.ReplaceAll(s, "see provisioning.log", "see provisioning diagnostics")
		return strings.ReplaceAll(s, "see guest-evidence.json", "see guest evidence")
	}
	r := &ProvisioningResult{Verified: failure == nil, HostKeyFingerprint: value.HostKeyFingerprint, Evidence: value.Evidence, Checks: append([]report.Check(nil), value.Checks...)}
	for i := range r.Checks {
		r.Checks[i].Detail = clean(r.Checks[i].Detail)
	}
	if failure == nil {
		return r
	}
	r.Error = clean(failure.Error())
	f, err := os.Open(filepath.Join(dir, "provisioning.log"))
	if err != nil {
		return r
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() {
		return r
	}
	const limit = int64(16 << 10)
	start := int64(0)
	if stat.Size() > limit {
		start = stat.Size() - limit
		r.DiagnosticsTruncated = true
	}
	if data, err := io.ReadAll(io.NewSectionReader(f, start, stat.Size()-start)); err == nil {
		r.Diagnostics = string(data)
	}
	return r
}
