// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && cgo

package main

/*
#include "pouf_vmbus.h"
*/
import "C"

import (
	"errors"
	"runtime"
	"unsafe"

	"pouf/internal/hyperv/synic"
	"pouf/internal/hyperv/vmbus"
)

//export PoufPartitionExecuteARM64
func PoufPartitionExecuteARM64(handle C.uint64_t, generation C.uint64_t, vp C.uint32_t, immediate C.uint32_t, registers *C.uint64_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return partitionAccess(handle, errbuf, errcap, func(p *synic.Partition) error {
		if registers == nil || immediate > 0xffff {
			return errors.New("invalid ARM64 hypercall arguments")
		}
		words := unsafe.Slice(registers, 4)
		var input [4]uint64
		for i := range input {
			input[i] = uint64(words[i])
		}
		result, err := p.ExecuteARM64HVC(uint64(generation), uint32(vp), uint16(immediate), input)
		if err == nil {
			for i := range result {
				words[i] = C.uint64_t(result[i])
			}
		}
		return err
	})
}

//export PoufPartitionExecuteARM64Fast
func PoufPartitionExecuteARM64Fast(handle C.uint64_t, generation C.uint64_t, vp C.uint32_t, immediate C.uint32_t, registers *C.uint64_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return partitionAccess(handle, errbuf, errcap, func(p *synic.Partition) error {
		if registers == nil || immediate > 0xffff {
			return errors.New("invalid ARM64 fast hypercall arguments")
		}
		words := unsafe.Slice(registers, 18)
		var input [18]uint64
		for i := range input {
			input[i] = uint64(words[i])
		}
		result, err := p.ExecuteARM64FastRegisterHVC(uint64(generation), uint32(vp), uint16(immediate), input)
		if err == nil {
			for i := range result {
				words[i] = C.uint64_t(result[i])
			}
		}
		return err
	})
}

type partitionClock struct {
	ops    C.PoufPartitionARM64ClockOps
	opaque unsafe.Pointer
}

func (c *partitionClock) read() (uint64, error) {
	var ticks C.uint64_t
	rc := C.pouf_partition_arm64_clock_read(&c.ops, c.opaque, &ticks)
	return uint64(ticks), partitionCallbackError("reference counter", rc)
}

//export PoufPartitionCreateWithARM64
func PoufPartitionCreateWithARM64(ops *C.PoufPartitionOps, opaque unsafe.Pointer, vpCount C.uint32_t, heartbeatID *C.uint8_t, devices *C.PoufPartitionDevices, clockOps *C.PoufPartitionARM64ClockOps, clockOpaque unsafe.Pointer, errbuf *C.char, errcap C.size_t) C.uint64_t {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	diagnostic(errbuf, errcap, nil)
	if clockOps == nil || C.pouf_partition_arm64_clock_ops_valid(clockOps) == 0 {
		diagnostic(errbuf, errcap, errors.New("invalid ARM64 clock ABI"))
		return 0
	}
	var list []vmbus.AdapterDevice
	if devices != nil {
		var err error
		list, err = partitionDeviceList(devices)
		if err != nil {
			diagnostic(errbuf, errcap, err)
			return 0
		}
	}
	clock := &partitionClock{ops: *clockOps, opaque: clockOpaque}
	return createPartition(ops, opaque, vpCount, heartbeatID, list, nil, clock, errbuf, errcap)
}
