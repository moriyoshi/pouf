// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"os/exec"
	"path/filepath"
	"testing"
)

func TestECNHandshakeProxy(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is required for the guest-test network proxy")
	}
	command := exec.Command(python, filepath.Join("testdata", "test_ecn_proxy.py"))
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("ECN handshake proxy: %v\n%s", err, output)
	}
}
