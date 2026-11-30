// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"context"
	"regexp"
	"strings"
	"testing"
)

func TestGuestNetworkRequiresSerialAssertion(t *testing.T) {
	_, err := Run(context.Background(), RunOptions{Config: Config{
		Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1, VerifyGuestNetwork: true,
	}})
	if err == nil || !strings.Contains(err.Error(), "--expect-serial") {
		t.Fatalf("missing serial assertion accepted: %v", err)
	}
	_, err = Run(context.Background(), RunOptions{ExpectSerial: regexp.MustCompile(".*"), Config: Config{
		Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1, VerifyGuestNetwork: true,
	}})
	if err == nil || !strings.Contains(err.Error(), "--expect-serial") {
		t.Fatalf("empty-matching serial assertion accepted: %v", err)
	}
}
