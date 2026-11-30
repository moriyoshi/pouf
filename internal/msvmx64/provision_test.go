// SPDX-License-Identifier: MIT OR Apache-2.0

package msvmx64

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pouf/internal/network"
	"pouf/internal/provider/azure"
	"pouf/internal/verify"
)

func TestAzureProvisioningRequiresFabricAndNetwork(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ready := func() azure.FabricSnapshot { return azure.FabricSnapshot{LastState: "Ready"} }
	networkReady := func() network.Snapshot { return network.Snapshot{DHCPACKs: 1, MetadataRequests: 1} }
	if err := waitAzureProvisioning(ctx, ready, networkReady); err != nil {
		t.Fatalf("completed evidence was rejected: %v", err)
	}
	if err := waitAzureProvisioning(ctx, func() azure.FabricSnapshot { return azure.FabricSnapshot{} }, networkReady); !errors.Is(err, context.Canceled) {
		t.Fatalf("missing fabric readiness was accepted: %v", err)
	}
	if err := waitAzureProvisioning(ctx, ready, func() network.Snapshot { return network.Snapshot{} }); !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), `fabric state "Ready", DHCP ACKs 0, metadata requests 0`) {
		t.Fatalf("missing network evidence was accepted or not reported: %v", err)
	}
}

func TestProvisioningFailureRetainsBoundedDiagnostics(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "provisioning.log"), []byte(strings.Repeat("x", 20<<10)+"guest failure"), 0600); err != nil {
		t.Fatal(err)
	}
	r := makeProvisioningResult(verify.Result{}, errors.New("see provisioning.log"), dir)
	if r.Verified || !r.DiagnosticsTruncated || len(r.Diagnostics) != 16<<10 || !strings.HasSuffix(r.Diagnostics, "guest failure") || strings.Contains(r.Error, "provisioning.log") {
		t.Fatalf("bad failure evidence: %+v", r)
	}
}
