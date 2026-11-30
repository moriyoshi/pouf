// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"sort"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ErrKVMRemapUnrecoverable means a failed transition could not be rolled
// back. The VM must remain stopped and the mapping must not be used again.
var ErrKVMRemapUnrecoverable = errors.New("KVM RAM remap rollback failed")

// KVMRemappableRAM owns one memfd-backed, 4 KiB-page-aligned RAM mapping.
// Bytes is borrowed; the owner must stop KVM, devices and all users before
// Close. It must not make other virtual aliases of this mapping.
type KVMRemappableRAM struct {
	mu       sync.Mutex
	fd       int
	data     []byte
	overlays map[uint64]int
	poisoned bool
	remap    func(page uint64, fd int, offset uint64) error
}

func NewKVMRemappableRAM(size int) (*KVMRemappableRAM, error) {
	if os.Getpagesize() != pageSize || size <= 0 || size%pageSize != 0 {
		return nil, ErrConfig
	}
	fd, err := unix.MemfdCreate("pouf-kvm-ram", unix.MFD_CLOEXEC)
	if err != nil {
		return nil, err
	}
	if err = unix.Ftruncate(fd, int64(size)); err != nil {
		unix.Close(fd)
		return nil, err
	}
	data, err := unix.Mmap(fd, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	r := &KVMRemappableRAM{fd: fd, data: data, overlays: make(map[uint64]int)}
	r.remap = r.remapPage
	return r, nil
}

// Bytes returns the borrowed KVM registration mapping. It becomes invalid
// after Close and must not be unmapped or remapped by the caller.
func (r *KVMRemappableRAM) Bytes() []byte { return r.data }

func (r *KVMRemappableRAM) remapPage(page uint64, fd int, offset uint64) error {
	address := uintptr(unsafe.Pointer(&r.data[int(page)]))
	got, _, errno := syscall.Syscall6(syscall.SYS_MMAP, address, pageSize,
		uintptr(unix.PROT_READ|unix.PROT_WRITE), uintptr(unix.MAP_SHARED|unix.MAP_FIXED), uintptr(fd), uintptr(offset))
	runtime.KeepAlive(r.data)
	if errno != 0 {
		return errno
	}
	if got != address {
		return fmt.Errorf("KVM RAM remap returned unexpected address")
	}
	return nil
}

// replacePages installs a fresh zero page for true and restores the original
// backing for false. The owner must quiesce guest execution and all other RAM
// users. It rolls back every attempted mapping on failure; a failed rollback
// poisons the owner and requires the VM to remain stopped.
func (r *KVMRemappableRAM) replacePages(changes map[uint64]bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fd < 0 || r.poisoned {
		return ErrKVMRemapUnrecoverable
	}
	type change struct {
		page, oldOffset, newOffset uint64
		oldFD, newFD               int
		newOverlay                 bool
	}
	pages := make([]uint64, 0, len(changes))
	for page := range changes {
		if page%pageSize != 0 || page > uint64(len(r.data)) || pageSize > uint64(len(r.data))-page {
			return ErrConfig
		}
		if !changes[page] {
			if _, ok := r.overlays[page]; !ok {
				return ErrConfig
			}
		}
		pages = append(pages, page)
	}
	sort.Slice(pages, func(i, j int) bool { return pages[i] < pages[j] })
	plan := make([]change, 0, len(pages))
	closeNew := func() {
		for _, c := range plan {
			if c.newOverlay {
				_ = unix.Close(c.newFD)
			}
		}
	}
	for _, page := range pages {
		c := change{page: page, oldFD: r.fd, oldOffset: page, newFD: r.fd, newOffset: page, newOverlay: changes[page]}
		if fd, ok := r.overlays[page]; ok {
			c.oldFD, c.oldOffset = fd, 0
		}
		if c.newOverlay {
			fd, err := unix.MemfdCreate("pouf-kvm-overlay", unix.MFD_CLOEXEC)
			if err != nil {
				closeNew()
				return err
			}
			if err = unix.Ftruncate(fd, pageSize); err != nil {
				_ = unix.Close(fd)
				closeNew()
				return err
			}
			c.newFD, c.newOffset = fd, 0
		}
		plan = append(plan, c)
	}
	for i, c := range plan {
		if err := r.remap(c.page, c.newFD, c.newOffset); err != nil {
			var rollback error
			for j := i; j >= 0; j-- {
				old := plan[j]
				rollback = errors.Join(rollback, r.remap(old.page, old.oldFD, old.oldOffset))
			}
			closeNew()
			if rollback != nil {
				r.poisoned = true
				return errors.Join(ErrKVMRemapUnrecoverable, err, rollback)
			}
			return err
		}
	}
	for _, c := range plan {
		if c.oldFD != r.fd {
			_ = unix.Close(c.oldFD)
		}
		if c.newOverlay {
			r.overlays[c.page] = c.newFD
		} else {
			delete(r.overlays, c.page)
		}
	}
	return nil
}

// Close releases the RAM mapping and all backing descriptors after the VM
// and every callback have stopped. A failed unmap is reported to the owner.
func (r *KVMRemappableRAM) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fd < 0 {
		return nil
	}
	if err := unix.Munmap(r.data); err != nil {
		return err
	}
	for _, fd := range r.overlays {
		_ = unix.Close(fd)
	}
	err := unix.Close(r.fd)
	r.fd, r.data, r.overlays = -1, nil, nil
	return err
}
