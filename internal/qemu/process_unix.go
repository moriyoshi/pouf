// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build unix && !linux

package qemu

import (
	"os/exec"
	"syscall"
)

// startQEMU starts cmd in its own process group, so a terminal interrupt
// reaches only pouf. Without a parent-death signal, QEMU can outlive a
// pouf process that is killed without running its cleanup.
func startQEMU(cmd *exec.Cmd, exited func(error)) error {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { exited(cmd.Wait()) }()
	return nil
}
