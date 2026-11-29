//go:build !linux

package msvmx64

import "os/exec"

// runQEMU runs QEMU without Linux process-group or parent-death settings.
// The VMBus plugin and this runner are supported only on Linux.
func runQEMU(cmd *exec.Cmd) error { return cmd.Run() }
