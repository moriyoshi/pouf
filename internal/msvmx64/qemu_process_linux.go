// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package msvmx64

import (
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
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

// inheritedFDPath names descriptor fd of the process that opens the path.
func inheritedFDPath(fd int) string { return "/proc/self/fd/" + strconv.Itoa(fd) }

// procFDUsable reports whether /proc resolves f's descriptor to f, so that a
// child can open or execute f through the descriptor it inherits.
func procFDUsable(f *os.File) bool {
	opened, err := f.Stat()
	if err != nil {
		return false
	}
	resolved, err := os.Stat(inheritedFDPath(int(f.Fd())))
	return err == nil && os.SameFile(opened, resolved)
}

// newSealableFile creates an anonymous memory file that can be sealed. It does
// not live on a mounted file system, so TMPDIR's noexec option cannot stop
// QEMU from mapping it. A kernel that requires memory files to be created
// without exec permission (vm.memfd_noexec=2) rejects the first attempt.
func newSealableFile(name string) (*os.File, error) {
	fd, err := unix.MemfdCreate(name, unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		fd, err = unix.MemfdCreate(name, unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_NOEXEC_SEAL)
	}
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "memfd:"+name), nil
}

// sealFile makes f's contents and size immutable for every process.
func sealFile(f *os.File) error {
	conn, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var sealErr error
	if err := conn.Control(func(fd uintptr) {
		_, sealErr = unix.FcntlInt(fd, unix.F_ADD_SEALS, unix.F_SEAL_SEAL|unix.F_SEAL_SHRINK|unix.F_SEAL_GROW|unix.F_SEAL_WRITE)
	}); err != nil {
		return err
	}
	return sealErr
}

// dirNoexec reports whether dir is on a file system mounted noexec.
func dirNoexec(dir string) bool {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return false
	}
	return st.Flags&unix.ST_NOEXEC != 0
}
