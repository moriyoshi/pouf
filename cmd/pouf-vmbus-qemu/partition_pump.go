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
	"time"
	"unsafe"

	"pouf/internal/hyperv/synic"
)

type nativeTimerPump struct {
	owner              *nativePartition
	ops                C.PoufPartitionTimerPumpOps
	opaque             unsafe.Pointer
	pump               *synic.SyntheticTimerPump
	external, internal uint64
}

func (h *nativeTimerPump) ArmSyntheticTimer(deadline, token uint64) error {
	if h.owner.nextPumpToken == ^uint64(0) {
		return errors.New("timer pump token exhausted")
	}
	h.owner.nextPumpToken++
	// Tokens are unique over the entire partition lifetime, including across
	// pump close/recreation, so a queued old callback cannot hit a new pump.
	external := h.owner.nextPumpToken
	if err := partitionCallbackError("timer arm", C.pouf_partition_timer_pump_arm(&h.ops, h.opaque, C.uint64_t(deadline), C.uint64_t(external))); err != nil {
		return err
	}
	h.external, h.internal = external, token
	return nil
}
func (h *nativeTimerPump) CancelSyntheticTimer() error {
	h.external = 0
	return partitionCallbackError("timer cancel", C.pouf_partition_timer_pump_cancel(&h.ops, h.opaque))
}

//export PoufPartitionTimerPumpCreate
func PoufPartitionTimerPumpCreate(handle C.uint64_t, generation C.uint64_t, maxPoll C.uint64_t, retry C.uint64_t, ops *C.PoufPartitionTimerPumpOps, opaque unsafe.Pointer, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return partitionInstanceAccess(handle, errbuf, errcap, func(inst *nativePartition) error {
		if inst.pump != nil || ops == nil || C.pouf_partition_timer_pump_ops_valid(ops) == 0 {
			return synic.ErrConfig
		}
		if _, _, err := inst.p.NextSyntheticTimerDeadline(uint64(generation)); err != nil {
			return err
		}
		h := &nativeTimerPump{owner: inst, ops: *ops, opaque: opaque}
		pump, err := synic.NewSyntheticTimerPump(inst.p, h, uint64(generation), uint64(maxPoll), uint64(retry))
		if err != nil {
			return err
		}
		h.pump = pump
		inst.pump = h
		return nil
	})
}

//export PoufPartitionTimerPumpResume
func PoufPartitionTimerPumpResume(handle C.uint64_t, ns C.int64_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return partitionInstanceAccess(handle, errbuf, errcap, func(inst *nativePartition) error {
		if inst.pump == nil || ns < 0 {
			return synic.ErrConfig
		}
		return inst.pump.pump.Resume(time.Unix(0, int64(ns)))
	})
}

//export PoufPartitionTimerPumpRefresh
func PoufPartitionTimerPumpRefresh(handle C.uint64_t, ns C.int64_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return partitionInstanceAccess(handle, errbuf, errcap, func(inst *nativePartition) error {
		if inst.pump == nil || ns < 0 {
			return synic.ErrConfig
		}
		return inst.pump.pump.Refresh(time.Unix(0, int64(ns)))
	})
}

//export PoufPartitionTimerPumpWake
func PoufPartitionTimerPumpWake(handle C.uint64_t, token C.uint64_t, ns C.int64_t, current *C.uint32_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return partitionInstanceAccess(handle, errbuf, errcap, func(inst *nativePartition) error {
		if inst.pump == nil || current == nil || ns < 0 {
			return synic.ErrConfig
		}
		h := inst.pump
		if h.external == 0 || uint64(token) != h.external {
			*current = 0
			return nil
		}
		ok, err := h.pump.OnWake(h.internal, time.Unix(0, int64(ns)))
		if err != nil {
			return err
		}
		*current = 0
		if ok {
			*current = 1
		}
		return nil
	})
}

//export PoufPartitionTimerPumpPause
func PoufPartitionTimerPumpPause(handle C.uint64_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return partitionInstanceAccess(handle, errbuf, errcap, func(inst *nativePartition) error {
		if inst.pump == nil {
			return synic.ErrConfig
		}
		return inst.pump.pump.Pause()
	})
}

//export PoufPartitionTimerPumpClose
func PoufPartitionTimerPumpClose(handle C.uint64_t, closed *C.uint32_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return partitionInstanceAccess(handle, errbuf, errcap, func(inst *nativePartition) error {
		if inst.pump == nil || closed == nil {
			return synic.ErrConfig
		}
		err := inst.pump.pump.Close()
		*closed = 0
		if inst.pump.pump.Closed() {
			inst.pump = nil
			*closed = 1
		}
		return err
	})
}
