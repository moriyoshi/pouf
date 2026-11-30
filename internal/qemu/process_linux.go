// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package qemu

import (
	"os/exec"
	"runtime"
	"syscall"
)

// startQEMU starts cmd in its own process group, so a terminal interrupt
// reaches only pouf, and asks the kernel to kill it if pouf dies. Linux
// delivers the parent-death signal when the forking thread exits, not the
// process, so the thread that starts QEMU stays locked until Wait returns.
// exited runs on that goroutine with the Wait result.
func startQEMU(cmd *exec.Cmd, exited func(error)) error {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	cmd.SysProcAttr.Pdeathsig = syscall.SIGKILL
	started := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		if err := cmd.Start(); err != nil {
			runtime.UnlockOSThread()
			started <- err
			return
		}
		started <- nil
		err := cmd.Wait()
		runtime.UnlockOSThread()
		exited(err)
	}()
	return <-started
}
