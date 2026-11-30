// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"context"
	"fmt"
	"runtime"
	"sync/atomic"
	"syscall"
	"unsafe"
)

const (
	kvmCheckExtensionRequest = 0xae03
	kvmRunRequest            = 0xae80
	kvmCapImmediateExit      = 136
	kvmImmediateExitMask     = uint32(1 << 8)
)

// KVMVCPU wraps a borrowed ARM64 KVM vCPU fd and its shared kvm_run mapping.
// The owner must keep both valid until all Run and Kick calls finish, must not
// access the first four mapping bytes concurrently, and must serialize all
// non-Run uses of the vCPU and KVM exit handling. The supplied interrupt
// callback must be nonblocking and signal the specified live OS thread without
// reentering this object. The VM frontend must install a suitable signal handler
// and ensure the signal interrupts KVM_RUN. The owner handles KVM exit state,
// incomplete userspace exits, guest memory, reset and shutdown.
//
// All VM vCPU entries and GIC state writes must use the same VPQuiescer. After
// a kick, a run loop may see either EINTR or ErrVPKicked and must retry only
// after processing any resulting state and honoring the coordinator barrier.
type KVMVCPU struct {
	fd      int
	vp      uint32
	mapping []byte
	running atomic.Bool
	closed  atomic.Bool
	tid     atomic.Int64
	latch   *LatchedVPKick
}

// NewKVMVCPU verifies KVM_CAP_IMMEDIATE_EXIT using the system KVM fd. The
// mapping must be the writable, page-aligned kvm_run mapping for vcpuFD.
func NewKVMVCPU(kvmFD, vcpuFD int, vp uint32, mapping []byte, interrupt func(tid int) error) (*KVMVCPU, error) {
	if kvmFD < 0 || vcpuFD < 0 || vp >= 256 || len(mapping) < 8 || uintptr(unsafe.Pointer(&mapping[0]))&3 != 0 || interrupt == nil {
		return nil, ErrConfig
	}
	cap, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(kvmFD), kvmCheckExtensionRequest, kvmCapImmediateExit)
	if errno != 0 {
		return nil, fmt.Errorf("check KVM immediate exit: %w", errno)
	}
	if cap == 0 {
		return nil, fmt.Errorf("KVM immediate exit unavailable: %w", ErrConfig)
	}
	v := &KVMVCPU{fd: vcpuFD, vp: vp, mapping: mapping}
	word := (*uint32)(unsafe.Pointer(&mapping[0]))
	latch, err := NewLatchedVPKick(func(on bool) error {
		if on {
			atomic.OrUint32(word, kvmImmediateExitMask)
		} else {
			atomic.AndUint32(word, ^kvmImmediateExitMask)
		}
		return nil
	}, func() error {
		tid := v.tid.Load()
		if tid == 0 {
			return fmt.Errorf("missing vCPU thread: %w", ErrConfig)
		}
		return interrupt(int(tid))
	})
	if err != nil {
		return nil, err
	}
	v.latch = latch
	return v, nil
}

// Kick requests that the vCPU leave or skip its next KVM_RUN entry.
func (v *KVMVCPU) Kick() error {
	if v.closed.Load() {
		return ErrConfig
	}
	return v.latch.Kick()
}

// kickIfRunning is for periodic wakeups, which must not accumulate on idle VPs.
func (v *KVMVCPU) kickIfRunning() error {
	if v.closed.Load() {
		return ErrConfig
	}
	return v.latch.KickIfRunning()
}

// Run performs one coordinated KVM_RUN on a pinned OS thread. ctx only
// cancels waiting to enter; the owner must use Kick to interrupt a running VP.
func (v *KVMVCPU) Run(ctx context.Context, q *VPQuiescer) error {
	if q == nil || ctx == nil || v.closed.Load() || !v.running.CompareAndSwap(false, true) {
		return ErrConfig
	}
	defer v.running.Store(false)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	v.tid.Store(int64(syscall.Gettid()))
	defer v.tid.Store(0)
	return q.Run(ctx, v.vp, func() error {
		return v.latch.Run(func() error {
			_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(v.fd), kvmRunRequest, 0)
			runtime.KeepAlive(v.mapping)
			if errno != 0 {
				return fmt.Errorf("KVM_RUN: %w", errno)
			}
			return nil
		})
	})
}
