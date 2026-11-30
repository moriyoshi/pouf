// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && cgo

package main

/*
#include "pouf_vmbus.h"
*/
import "C"

import (
	"encoding/binary"
	"errors"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"pouf/internal/hyperv/synic"
)

type nativeMSVMX64 struct {
	mu       sync.Mutex
	platform *synic.MSVMX64Platform
	closed   bool
}

var msvmX64Registry = struct {
	sync.Mutex
	next uint64
	all  map[uint64]*nativeMSVMX64
}{all: map[uint64]*nativeMSVMX64{}}

type msvmX64Callbacks struct {
	ops    C.PoufMSVMX64Ops
	opaque unsafe.Pointer
}

func msvmX64Find(handle uint64) *nativeMSVMX64 {
	msvmX64Registry.Lock()
	defer msvmX64Registry.Unlock()
	return msvmX64Registry.all[handle]
}
func msvmX64Access(handle C.uint64_t, errbuf *C.char, errcap C.size_t, fn func(*synic.MSVMX64Platform) error) C.int {
	inst := msvmX64Find(uint64(handle))
	if inst == nil {
		return partitionResult(errors.New("invalid firmware handle"), errbuf, errcap)
	}
	inst.mu.Lock()
	defer inst.mu.Unlock()
	if inst.closed {
		return partitionResult(errors.New("closed firmware handle"), errbuf, errcap)
	}
	return partitionResult(fn(inst.platform), errbuf, errcap)
}

//export PoufMSVMX64Create
func PoufMSVMX64Create(memoryOps *C.PoufPartitionOps, memoryOpaque unsafe.Pointer, ops *C.PoufMSVMX64Ops, opaque unsafe.Pointer, generation *C.uint8_t, errbuf *C.char, errcap C.size_t) C.uint64_t {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	diagnostic(errbuf, errcap, nil)
	if memoryOps == nil || C.pouf_partition_ops_valid(memoryOps) == 0 || ops == nil || C.pouf_msvm_x64_ops_valid(ops) == 0 || generation == nil {
		diagnostic(errbuf, errcap, errors.New("invalid x64 firmware ABI"))
		return 0
	}
	memory := &partitionMemory{ops: *memoryOps, opaque: memoryOpaque}
	callbacks := &msvmX64Callbacks{ops: *ops, opaque: opaque}
	var id [16]byte
	copy(id[:], unsafe.Slice((*byte)(unsafe.Pointer(generation)), len(id)))
	platform, err := synic.NewMSVMX64VolatilePlatform(synic.MSVMX64PlatformConfig{
		Memory: memory, GenerationID: id,
		Now: func() time.Time { return time.Unix(0, int64(C.pouf_msvm_x64_now(&callbacks.ops, callbacks.opaque))) },
		GenerationNotify: func() error {
			return partitionCallbackError("generation notify", C.pouf_msvm_x64_notify(&callbacks.ops, callbacks.opaque))
		},
		WatchdogExpired: func() error {
			return partitionCallbackError("watchdog expiry", C.pouf_msvm_x64_watchdog(&callbacks.ops, callbacks.opaque))
		},
		BootFinalize: func(bits uint32) error {
			return partitionCallbackError("boot finalize", C.pouf_msvm_x64_finalize(&callbacks.ops, callbacks.opaque, C.uint32_t(bits)))
		},
		Diagnostics: func(gpa uint64) error {
			return partitionCallbackError("firmware diagnostics", C.pouf_msvm_x64_diagnostics(&callbacks.ops, callbacks.opaque, C.uint64_t(gpa)))
		},
		EventLog: func(gpa uint64) error {
			return partitionCallbackError("firmware event log", C.pouf_msvm_x64_event_log(&callbacks.ops, callbacks.opaque, C.uint64_t(gpa)))
		},
	})
	if err != nil {
		diagnostic(errbuf, errcap, err)
		return 0
	}
	msvmX64Registry.Lock()
	defer msvmX64Registry.Unlock()
	if msvmX64Registry.next == ^uint64(0) {
		diagnostic(errbuf, errcap, errors.New("firmware handles exhausted"))
		return 0
	}
	msvmX64Registry.next++
	msvmX64Registry.all[msvmX64Registry.next] = &nativeMSVMX64{platform: platform}
	return C.uint64_t(msvmX64Registry.next)
}

//export PoufMSVMX64Port
func PoufMSVMX64Port(handle C.uint64_t, port C.uint32_t, write C.uint32_t, value *C.uint32_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return msvmX64Access(handle, errbuf, errcap, func(p *synic.MSVMX64Platform) error {
		if value == nil || port > 0xffff || write > 1 {
			return synic.ErrConfig
		}
		var data [4]byte
		binary.LittleEndian.PutUint32(data[:], uint32(*value))
		if err := p.IO.Access(uint16(port), data[:], write != 0); err != nil {
			return err
		}
		if write == 0 {
			*value = C.uint32_t(binary.LittleEndian.Uint32(data[:]))
		}
		return nil
	})
}

//export PoufMSVMX64Poll
func PoufMSVMX64Poll(handle C.uint64_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return msvmX64Access(handle, errbuf, errcap, func(p *synic.MSVMX64Platform) error { return p.Poll() })
}

//export PoufMSVMX64Deadline
func PoufMSVMX64Deadline(handle C.uint64_t, deadline *C.int64_t, armed *C.uint32_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return msvmX64Access(handle, errbuf, errcap, func(p *synic.MSVMX64Platform) error {
		if deadline == nil || armed == nil {
			return synic.ErrConfig
		}
		when, active := p.Deadline()
		*deadline, *armed = 0, 0
		if active {
			*deadline, *armed = C.int64_t(when.UnixNano()), 1
		}
		return nil
	})
}

//export PoufMSVMX64UpdateGeneration
func PoufMSVMX64UpdateGeneration(handle C.uint64_t, generation *C.uint8_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return msvmX64Access(handle, errbuf, errcap, func(p *synic.MSVMX64Platform) error {
		if generation == nil {
			return synic.ErrConfig
		}
		var id [16]byte
		copy(id[:], unsafe.Slice((*byte)(unsafe.Pointer(generation)), len(id)))
		return p.UpdateGenerationID(id)
	})
}

//export PoufMSVMX64Close
func PoufMSVMX64Close(handle C.uint64_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	inst := msvmX64Find(uint64(handle))
	if inst == nil {
		return partitionResult(errors.New("invalid firmware handle"), errbuf, errcap)
	}
	inst.mu.Lock()
	defer inst.mu.Unlock()
	if inst.closed {
		return partitionResult(errors.New("closed firmware handle"), errbuf, errcap)
	}
	inst.closed = true
	msvmX64Registry.Lock()
	delete(msvmX64Registry.all, uint64(handle))
	msvmX64Registry.Unlock()
	return partitionResult(nil, errbuf, errcap)
}
