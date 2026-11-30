// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && cgo

package main

/*
#include "pouf_vmbus.h"
*/
import "C"

import (
	"encoding/json"
	"fmt"
	"runtime"
	"sync"
	"unsafe"

	"pouf/internal/hyperv/storvsp"
)

type nativeDisk struct {
	ops      C.PoufStorOps
	opaque   unsafe.Pointer
	capacity int64
	readonly bool
}

func (n *nativeDisk) Capacity() int64 { return n.capacity }
func (n *nativeDisk) ReadOnly() bool  { return n.readonly }
func (n *nativeDisk) ReadAt(p []byte, off int64) (int, error) {
	rc := C.pouf_stor_read(&n.ops, n.opaque, C.int64_t(off), (*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(p))), C.size_t(len(p)))
	if rc != 0 {
		return 0, fmt.Errorf("QEMU block read: %d", rc)
	}
	return len(p), nil
}
func (n *nativeDisk) WriteAt(p []byte, off int64) (int, error) {
	rc := C.pouf_stor_write(&n.ops, n.opaque, C.int64_t(off), (*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(p))), C.size_t(len(p)))
	if rc != 0 {
		return 0, fmt.Errorf("QEMU block write: %d", rc)
	}
	return len(p), nil
}
func (n *nativeDisk) Sync() error {
	if rc := C.pouf_stor_flush(&n.ops, n.opaque); rc != 0 {
		return fmt.Errorf("QEMU block flush: %d", rc)
	}
	return nil
}

type nativeDMA struct {
	disk    *nativeDisk
	request unsafe.Pointer
	size    int
}

func (n *nativeDMA) Len() int { return n.size }
func (n *nativeDMA) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off > int64(n.size) || len(p) > n.size-int(off) {
		return 0, fmt.Errorf("DMA read bounds")
	}
	rc := C.pouf_stor_dma_read(&n.disk.ops, n.request, C.uint64_t(off), (*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(p))), C.size_t(len(p)))
	if rc != 0 {
		return 0, fmt.Errorf("QEMU DMA read: %d", rc)
	}
	return len(p), nil
}
func (n *nativeDMA) WriteAt(p []byte, off int64) (int, error) {
	if off < 0 || off > int64(n.size) || len(p) > n.size-int(off) {
		return 0, fmt.Errorf("DMA write bounds")
	}
	rc := C.pouf_stor_dma_write(&n.disk.ops, n.request, C.uint64_t(off), (*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(p))), C.size_t(len(p)))
	if rc != 0 {
		return 0, fmt.Errorf("QEMU DMA write: %d", rc)
	}
	return len(p), nil
}

type storInstance struct {
	mu             sync.Mutex
	disk           *nativeDisk
	controller     *storvsp.Controller
	closed, failed bool
}

var storRegistry = struct {
	sync.Mutex
	instances map[uint64]*storInstance
}{instances: map[uint64]*storInstance{}}

//export PoufStorCreate
func PoufStorCreate(ops *C.PoufStorOps, opaque unsafe.Pointer, serial *C.char, serialSize C.size_t, errbuf *C.char, errcap C.size_t) C.uint64_t {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	diagnostic(errbuf, errcap, nil)
	if ops == nil || C.pouf_stor_ops_valid(ops) == 0 || serial == nil || serialSize == 0 || serialSize > 32 {
		diagnostic(errbuf, errcap, fmt.Errorf("invalid Pouf storage ABI, callbacks, or serial"))
		return 0
	}
	n := &nativeDisk{ops: *ops, opaque: opaque}
	var capacity C.int64_t
	var readonly C.uint32_t
	rc := C.pouf_stor_info(&n.ops, n.opaque, &capacity, &readonly)
	if rc != 0 || readonly > 1 {
		diagnostic(errbuf, errcap, fmt.Errorf("QEMU disk info: %d", rc))
		return 0
	}
	n.capacity = int64(capacity)
	n.readonly = readonly != 0
	c, err := storvsp.New(n, string(unsafe.Slice((*byte)(unsafe.Pointer(serial)), int(serialSize))))
	if err != nil {
		diagnostic(errbuf, errcap, err)
		return 0
	}
	// Share the heartbeat handle allocator so cross-service handles never alias.
	registry.Lock()
	if registry.next == ^uint64(0) {
		registry.Unlock()
		diagnostic(errbuf, errcap, fmt.Errorf("Pouf handle space exhausted"))
		return 0
	}
	registry.next++
	handle := registry.next
	registry.Unlock()
	storRegistry.Lock()
	storRegistry.instances[handle] = &storInstance{disk: n, controller: c}
	storRegistry.Unlock()
	return C.uint64_t(handle)
}

func storAccess(handle C.uint64_t, errbuf *C.char, errcap C.size_t, fn func(*storInstance) error) C.int {
	diagnostic(errbuf, errcap, nil)
	storRegistry.Lock()
	inst := storRegistry.instances[uint64(handle)]
	storRegistry.Unlock()
	if inst == nil {
		diagnostic(errbuf, errcap, fmt.Errorf("closed or invalid Pouf storage handle"))
		return -1
	}
	inst.mu.Lock()
	defer inst.mu.Unlock()
	if inst.closed {
		diagnostic(errbuf, errcap, fmt.Errorf("closed Pouf storage handle"))
		return -1
	}
	if err := fn(inst); err != nil {
		diagnostic(errbuf, errcap, err)
		return -1
	}
	return 0
}

//export PoufStorProcess
func PoufStorProcess(handle C.uint64_t, request unsafe.Pointer, packet *C.uint8_t, packetSize C.size_t, dmaSize C.size_t, out *C.uint8_t, outSize C.size_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return storAccess(handle, errbuf, errcap, func(inst *storInstance) error {
		if inst.failed {
			return fmt.Errorf("storage transport failed; reset required")
		}
		if packet == nil || packetSize != storvsp.PacketSize || out == nil || outSize != storvsp.PacketSize ||
			dmaSize > storvsp.MaxTransfer || (dmaSize > 0 && request == nil) {
			return fmt.Errorf("invalid storage request buffers")
		}
		var p [storvsp.PacketSize]byte
		copy(p[:], unsafe.Slice((*byte)(unsafe.Pointer(packet)), storvsp.PacketSize))
		var data storvsp.Buffer
		if dmaSize != 0 {
			data = &nativeDMA{disk: inst.disk, request: request, size: int(dmaSize)}
		}
		response, err := inst.controller.Process(p[:], data)
		if err != nil {
			inst.failed = true
			return err
		}
		copy(unsafe.Slice((*byte)(unsafe.Pointer(out)), storvsp.PacketSize), response[:])
		return nil
	})
}

//export PoufStorReset
func PoufStorReset(handle C.uint64_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return storAccess(handle, errbuf, errcap, func(inst *storInstance) error {
		if err := inst.controller.Reset(); err != nil {
			return err
		}
		inst.failed = false
		return nil
	})
}

//export PoufStorSnapshot
func PoufStorSnapshot(handle C.uint64_t, out *C.char, capacity C.size_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return storAccess(handle, errbuf, errcap, func(inst *storInstance) error {
		if out == nil || capacity == 0 || capacity > 4096 {
			return fmt.Errorf("invalid storage snapshot buffer")
		}
		raw, err := json.Marshal(inst.controller.Snapshot())
		if err != nil {
			return err
		}
		if len(raw)+1 > int(capacity) {
			return fmt.Errorf("storage snapshot buffer too small")
		}
		dst := unsafe.Slice((*byte)(unsafe.Pointer(out)), int(capacity))
		copy(dst, raw)
		dst[len(raw)] = 0
		return nil
	})
}

//export PoufStorClose
func PoufStorClose(handle C.uint64_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	storRegistry.Lock()
	inst := storRegistry.instances[uint64(handle)]
	delete(storRegistry.instances, uint64(handle))
	storRegistry.Unlock()
	if inst == nil {
		return -1
	}
	inst.mu.Lock()
	defer inst.mu.Unlock()
	inst.closed = true
	return 0
}
