//go:build linux

package msvmx64

import (
	"os/exec"
	"runtime"
	"syscall"
)

// runQEMU starts QEMU in its own process group with a parent-death signal and
// waits for it. A terminal interrupt then reaches only pouf, which stops QEMU
// through the command context and reports the cancellation, and QEMU is
// killed if pouf dies without running its cleanup. Linux delivers the
// parent-death signal when the thread that forked the child exits, so that
// thread stays locked to this goroutine until Wait returns.
func runQEMU(cmd *exec.Cmd) error {
	configureQEMUProcess(cmd)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return cmd.Run()
}

func configureQEMUProcess(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	cmd.SysProcAttr.Pdeathsig = syscall.SIGKILL
}
