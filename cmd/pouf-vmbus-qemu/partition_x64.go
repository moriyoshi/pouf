// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && cgo

package main

/*
#include "pouf_vmbus.h"
*/
import "C"

import (
	"errors"
	"fmt"
	"runtime"
	"time"
	"unsafe"

	"pouf/internal/hyperv/shutdown"
	"pouf/internal/hyperv/synic"
	"pouf/internal/hyperv/timesync"
	"pouf/internal/hyperv/vmbus"
)

type partitionCPU struct {
	ops    C.PoufPartitionX64Ops
	opaque unsafe.Pointer
}

func overlayResult(name string, rc C.int) error {
	if rc == C.POUF_PARTITION_BAD_REGISTER {
		return errors.Join(synic.ErrConfig, fmt.Errorf("%s rejected guest mapping", name))
	}
	return partitionCallbackError(name, rc)
}
func (c *partitionCPU) validate(gpa uint64) error {
	return overlayResult("validate overlay page", C.pouf_partition_x64_validate(&c.ops, c.opaque, C.uint64_t(gpa)))
}
func (c *partitionCPU) ValidateHypercallGPA(gpa uint64) error { return c.validate(gpa) }
func (c *partitionCPU) ValidateVPAssistGPA(gpa uint64) error  { return c.validate(gpa) }
func boolInt(v bool) C.int {
	if v {
		return 1
	}
	return 0
}
func (c *partitionCPU) SetHypercallOverlay(oldEnabled bool, oldGPA uint64, newEnabled bool, newGPA uint64) error {
	rc := C.pouf_partition_x64_hypercall_overlay(&c.ops, c.opaque, boolInt(oldEnabled), C.uint64_t(oldGPA), boolInt(newEnabled), C.uint64_t(newGPA))
	return overlayResult("hypercall overlay", rc)
}
func (c *partitionCPU) SetVPAssistOverlay(vp uint32, oldEnabled bool, oldGPA uint64, newEnabled bool, newGPA uint64) error {
	rc := C.pouf_partition_x64_assist_overlay(&c.ops, c.opaque, C.uint32_t(vp), boolInt(oldEnabled), C.uint64_t(oldGPA), boolInt(newEnabled), C.uint64_t(newGPA))
	return overlayResult("VP assist overlay", rc)
}

//export PoufPartitionCreateWithX64
func PoufPartitionCreateWithX64(ops *C.PoufPartitionOps, opaque unsafe.Pointer, vpCount C.uint32_t, heartbeatID *C.uint8_t, devices *C.PoufPartitionDevices, cpuOps *C.PoufPartitionX64Ops, cpuOpaque unsafe.Pointer, errbuf *C.char, errcap C.size_t) C.uint64_t {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	diagnostic(errbuf, errcap, nil)
	if cpuOps == nil || C.pouf_partition_x64_ops_valid(cpuOps) == 0 {
		diagnostic(errbuf, errcap, errors.New("invalid x64 overlay ABI"))
		return 0
	}
	list, err := partitionDeviceList(devices)
	if err != nil {
		diagnostic(errbuf, errcap, err)
		return 0
	}
	cpu := &partitionCPU{ops: *cpuOps, opaque: cpuOpaque}
	return createPartition(ops, opaque, vpCount, heartbeatID, list, cpu, nil, errbuf, errcap)
}

//export PoufPartitionExecuteX64
func PoufPartitionExecuteX64(handle C.uint64_t, generation C.uint64_t, vp C.uint32_t, protectedMode C.uint32_t, cpl C.uint32_t, control C.uint64_t, input C.uint64_t, status *C.uint16_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return partitionAccess(handle, errbuf, errcap, func(p *synic.Partition) error {
		if status == nil || protectedMode > 1 || cpl > 3 {
			return errors.New("invalid x64 hypercall arguments")
		}
		result, err := p.ExecuteX64Hypercall(uint64(generation), uint32(vp), protectedMode != 0, uint8(cpl), uint64(control), uint64(input))
		if err == nil {
			*status = C.uint16_t(result)
		}
		return err
	})
}

//export PoufPartitionExecuteX86Registers
func PoufPartitionExecuteX86Registers(handle C.uint64_t, generation C.uint64_t, vp C.uint32_t, protectedMode C.uint32_t, cpl C.uint32_t, longMode C.uint32_t, registers *C.uint64_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return partitionAccess(handle, errbuf, errcap, func(p *synic.Partition) error {
		if registers == nil || protectedMode > 1 || cpl > 3 || longMode > 1 {
			return errors.New("invalid x86 register arguments")
		}
		input := unsafe.Slice(registers, 4)
		var regs synic.X86HypercallRegisters
		for i := range regs {
			regs[i] = uint64(input[i])
		}
		if err := p.ExecuteX86HypercallRegisters(uint64(generation), uint32(vp), protectedMode != 0, uint8(cpl), longMode != 0, &regs); err != nil {
			return err
		}
		for i := range regs {
			input[i] = C.uint64_t(regs[i])
		}
		return nil
	})
}

// partitionAutoEOIInjector is only installed by the explicitly opted-in
// constructor, so older backends keep rejecting AutoEOI SINT writes.
type partitionAutoEOIInjector struct {
	*partitionMemory
	ops    C.PoufPartitionAutoEOIOps
	opaque unsafe.Pointer
}

func (i *partitionAutoEOIInjector) InjectAutoEOI(vp uint32, vector uint8) (bool, error) {
	rc := C.pouf_partition_auto_eoi_inject(&i.ops, i.opaque, C.uint32_t(vp), C.uint8_t(vector))
	if rc == C.POUF_IO_AGAIN {
		return false, nil
	}
	return rc == C.POUF_IO_OK, partitionCallbackError("auto-EOI inject", rc)
}

//export PoufPartitionCreateWithX64AutoEOI
func PoufPartitionCreateWithX64AutoEOI(ops *C.PoufPartitionOps, opaque unsafe.Pointer, vpCount C.uint32_t, heartbeatID *C.uint8_t, devices *C.PoufPartitionDevices, cpuOps *C.PoufPartitionX64Ops, cpuOpaque unsafe.Pointer, autoOps *C.PoufPartitionAutoEOIOps, autoOpaque unsafe.Pointer, errbuf *C.char, errcap C.size_t) C.uint64_t {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	diagnostic(errbuf, errcap, nil)
	if cpuOps == nil || C.pouf_partition_x64_ops_valid(cpuOps) == 0 || autoOps == nil || C.pouf_partition_auto_eoi_ops_valid(autoOps) == 0 {
		diagnostic(errbuf, errcap, errors.New("invalid x64 overlay or auto-EOI ABI"))
		return 0
	}
	list, err := partitionDeviceList(devices)
	if err != nil {
		diagnostic(errbuf, errcap, err)
		return 0
	}
	cpu := &partitionCPU{ops: *cpuOps, opaque: cpuOpaque}
	return createPartitionWithAutoEOI(ops, opaque, vpCount, heartbeatID, list, cpu, nil, autoOps, autoOpaque, false, errbuf, errcap)
}

//export PoufPartitionCreateWithX64Clock
func PoufPartitionCreateWithX64Clock(ops *C.PoufPartitionOps, opaque unsafe.Pointer, vpCount C.uint32_t, heartbeatID *C.uint8_t, devices *C.PoufPartitionDevices, cpuOps *C.PoufPartitionX64Ops, cpuOpaque unsafe.Pointer, autoOps *C.PoufPartitionAutoEOIOps, autoOpaque unsafe.Pointer, clockOps *C.PoufPartitionReferenceClockOps, clockOpaque unsafe.Pointer, errbuf *C.char, errcap C.size_t) C.uint64_t {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	diagnostic(errbuf, errcap, nil)
	if cpuOps == nil || C.pouf_partition_x64_ops_valid(cpuOps) == 0 || (autoOps != nil && C.pouf_partition_auto_eoi_ops_valid(autoOps) == 0) || clockOps == nil || C.pouf_partition_arm64_clock_ops_valid(clockOps) == 0 {
		diagnostic(errbuf, errcap, errors.New("invalid x64 overlay, auto-EOI or reference clock ABI"))
		return 0
	}
	list, err := partitionDeviceList(devices)
	if err != nil {
		diagnostic(errbuf, errcap, err)
		return 0
	}
	cpu := &partitionCPU{ops: *cpuOps, opaque: cpuOpaque}
	clock := &partitionClock{ops: *clockOps, opaque: clockOpaque}
	return createPartitionWithAutoEOI(ops, opaque, vpCount, heartbeatID, list, cpu, clock, autoOps, autoOpaque, false, errbuf, errcap)
}

//export PoufPartitionCreateWithX64Timers
func PoufPartitionCreateWithX64Timers(ops *C.PoufPartitionOps, opaque unsafe.Pointer, vpCount C.uint32_t, heartbeatID *C.uint8_t, devices *C.PoufPartitionDevices, cpuOps *C.PoufPartitionX64Ops, cpuOpaque unsafe.Pointer, autoOps *C.PoufPartitionAutoEOIOps, autoOpaque unsafe.Pointer, clockOps *C.PoufPartitionReferenceClockOps, clockOpaque unsafe.Pointer, errbuf *C.char, errcap C.size_t) C.uint64_t {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	diagnostic(errbuf, errcap, nil)
	if cpuOps == nil || C.pouf_partition_x64_ops_valid(cpuOps) == 0 || (autoOps != nil && C.pouf_partition_auto_eoi_ops_valid(autoOps) == 0) || clockOps == nil || C.pouf_partition_arm64_clock_ops_valid(clockOps) == 0 {
		diagnostic(errbuf, errcap, errors.New("invalid x64 overlay, auto-EOI or reference clock ABI"))
		return 0
	}
	list, err := partitionDeviceList(devices)
	if err != nil {
		diagnostic(errbuf, errcap, err)
		return 0
	}
	cpu := &partitionCPU{ops: *cpuOps, opaque: cpuOpaque}
	clock := &partitionClock{ops: *clockOps, opaque: clockOpaque}
	return createPartitionWithAutoEOI(ops, opaque, vpCount, heartbeatID, list, cpu, clock, autoOps, autoOpaque, true, errbuf, errcap)
}

// partitionSynICOverlay is installed only for the opt-in constructor.
type partitionSynICOverlay struct {
	ops    C.PoufPartitionSynICOverlayOps
	opaque unsafe.Pointer
}

func (o *partitionSynICOverlay) SetSynICPages(vp uint32, oldMessage, oldEvent, newMessage, newEvent uint64) error {
	rc := C.pouf_partition_synic_overlay_set(&o.ops, o.opaque, C.uint32_t(vp), C.uint64_t(oldMessage), C.uint64_t(oldEvent), C.uint64_t(newMessage), C.uint64_t(newEvent))
	return overlayResult("SynIC page overlay", rc)
}

//export PoufPartitionCreateWithX64SynIC
func PoufPartitionCreateWithX64SynIC(ops *C.PoufPartitionOps, opaque unsafe.Pointer, vpCount C.uint32_t, heartbeatID *C.uint8_t, devices *C.PoufPartitionDevices, cpuOps *C.PoufPartitionX64Ops, cpuOpaque unsafe.Pointer, autoOps *C.PoufPartitionAutoEOIOps, autoOpaque unsafe.Pointer, clockOps *C.PoufPartitionReferenceClockOps, clockOpaque unsafe.Pointer, timers C.uint32_t, pageOps *C.PoufPartitionSynICOverlayOps, pageOpaque unsafe.Pointer, errbuf *C.char, errcap C.size_t) C.uint64_t {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	diagnostic(errbuf, errcap, nil)
	if cpuOps == nil || C.pouf_partition_x64_ops_valid(cpuOps) == 0 || (autoOps != nil && C.pouf_partition_auto_eoi_ops_valid(autoOps) == 0) || (clockOps != nil && C.pouf_partition_arm64_clock_ops_valid(clockOps) == 0) || timers > 1 || (timers != 0 && clockOps == nil) || pageOps == nil || C.pouf_partition_synic_overlay_ops_valid(pageOps) == 0 {
		diagnostic(errbuf, errcap, errors.New("invalid x64 partition or SynIC overlay ABI"))
		return 0
	}
	list, err := partitionDeviceList(devices)
	if err != nil {
		diagnostic(errbuf, errcap, err)
		return 0
	}
	cpu := &partitionCPU{ops: *cpuOps, opaque: cpuOpaque}
	var clock *partitionClock
	if clockOps != nil {
		clock = &partitionClock{ops: *clockOps, opaque: clockOpaque}
	}
	pages := &partitionSynICOverlay{ops: *pageOps, opaque: pageOpaque}
	return createPartitionFull(ops, opaque, vpCount, heartbeatID, list, cpu, clock, autoOps, autoOpaque, timers != 0, pages, nil, errbuf, errcap)
}

type partitionLazyTimer struct {
	ops    C.PoufPartitionLazyTimerOps
	opaque unsafe.Pointer
}

func (l *partitionLazyTimer) available(vp uint32) (bool, error) {
	var value C.uint32_t
	rc := C.pouf_partition_lazy_timer_available(&l.ops, l.opaque, C.uint32_t(vp), &value)
	if err := partitionCallbackError("lazy timer availability", rc); err != nil {
		return false, err
	}
	if value > 1 {
		return false, errors.New("invalid lazy timer availability")
	}
	return value != 0, nil
}

//export PoufPartitionCreateWithX64LazyTimers
func PoufPartitionCreateWithX64LazyTimers(ops *C.PoufPartitionOps, opaque unsafe.Pointer, vpCount C.uint32_t, heartbeatID *C.uint8_t, devices *C.PoufPartitionDevices, cpuOps *C.PoufPartitionX64Ops, cpuOpaque unsafe.Pointer, autoOps *C.PoufPartitionAutoEOIOps, autoOpaque unsafe.Pointer, clockOps *C.PoufPartitionReferenceClockOps, clockOpaque unsafe.Pointer, pageOps *C.PoufPartitionSynICOverlayOps, pageOpaque unsafe.Pointer, lazyOps *C.PoufPartitionLazyTimerOps, lazyOpaque unsafe.Pointer, errbuf *C.char, errcap C.size_t) C.uint64_t {
	return createX64LazyTimers(ops, opaque, vpCount, heartbeatID, devices, cpuOps, cpuOpaque, autoOps, autoOpaque, clockOps, clockOpaque, pageOps, pageOpaque, lazyOps, lazyOpaque, false, false, errbuf, errcap)
}

//export PoufPartitionCreateWithX64TimeSync
func PoufPartitionCreateWithX64TimeSync(ops *C.PoufPartitionOps, opaque unsafe.Pointer, vpCount C.uint32_t, heartbeatID *C.uint8_t, devices *C.PoufPartitionDevices, cpuOps *C.PoufPartitionX64Ops, cpuOpaque unsafe.Pointer, autoOps *C.PoufPartitionAutoEOIOps, autoOpaque unsafe.Pointer, clockOps *C.PoufPartitionReferenceClockOps, clockOpaque unsafe.Pointer, pageOps *C.PoufPartitionSynICOverlayOps, pageOpaque unsafe.Pointer, lazyOps *C.PoufPartitionLazyTimerOps, lazyOpaque unsafe.Pointer, errbuf *C.char, errcap C.size_t) C.uint64_t {
	return createX64LazyTimers(ops, opaque, vpCount, heartbeatID, devices, cpuOps, cpuOpaque, autoOps, autoOpaque, clockOps, clockOpaque, pageOps, pageOpaque, lazyOps, lazyOpaque, true, false, errbuf, errcap)
}

//export PoufPartitionCreateWithX64Services
func PoufPartitionCreateWithX64Services(ops *C.PoufPartitionOps, opaque unsafe.Pointer, vpCount C.uint32_t, heartbeatID *C.uint8_t, devices *C.PoufPartitionDevices, cpuOps *C.PoufPartitionX64Ops, cpuOpaque unsafe.Pointer, autoOps *C.PoufPartitionAutoEOIOps, autoOpaque unsafe.Pointer, clockOps *C.PoufPartitionReferenceClockOps, clockOpaque unsafe.Pointer, pageOps *C.PoufPartitionSynICOverlayOps, pageOpaque unsafe.Pointer, lazyOps *C.PoufPartitionLazyTimerOps, lazyOpaque unsafe.Pointer, timeSync C.uint32_t, errbuf *C.char, errcap C.size_t) C.uint64_t {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if timeSync > 1 {
		diagnostic(errbuf, errcap, errors.New("invalid time synchronization setting"))
		return 0
	}
	return createX64LazyTimers(ops, opaque, vpCount, heartbeatID, devices, cpuOps, cpuOpaque, autoOps, autoOpaque, clockOps, clockOpaque, pageOps, pageOpaque, lazyOps, lazyOpaque, timeSync != 0, true, errbuf, errcap)
}

func createX64LazyTimers(ops *C.PoufPartitionOps, opaque unsafe.Pointer, vpCount C.uint32_t, heartbeatID *C.uint8_t, devices *C.PoufPartitionDevices, cpuOps *C.PoufPartitionX64Ops, cpuOpaque unsafe.Pointer, autoOps *C.PoufPartitionAutoEOIOps, autoOpaque unsafe.Pointer, clockOps *C.PoufPartitionReferenceClockOps, clockOpaque unsafe.Pointer, pageOps *C.PoufPartitionSynICOverlayOps, pageOpaque unsafe.Pointer, lazyOps *C.PoufPartitionLazyTimerOps, lazyOpaque unsafe.Pointer, enableTimeSync, enableShutdown bool, errbuf *C.char, errcap C.size_t) C.uint64_t {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	diagnostic(errbuf, errcap, nil)
	if cpuOps == nil || C.pouf_partition_x64_ops_valid(cpuOps) == 0 || (autoOps != nil && C.pouf_partition_auto_eoi_ops_valid(autoOps) == 0) || clockOps == nil || C.pouf_partition_arm64_clock_ops_valid(clockOps) == 0 || pageOps == nil || C.pouf_partition_synic_overlay_ops_valid(pageOps) == 0 || lazyOps == nil || C.pouf_partition_lazy_timer_ops_valid(lazyOps) == 0 {
		diagnostic(errbuf, errcap, errors.New("invalid x64 lazy timer ABI"))
		return 0
	}
	list, err := partitionDeviceList(devices)
	if err != nil {
		diagnostic(errbuf, errcap, err)
		return 0
	}
	cpu := &partitionCPU{ops: *cpuOps, opaque: cpuOpaque}
	clock := &partitionClock{ops: *clockOps, opaque: clockOpaque}
	if enableTimeSync {
		device, err := timesync.NewDevice(func() (time.Time, uint64, error) {
			reference, err := clock.read()
			return time.Now(), reference, err
		})
		if err != nil {
			diagnostic(errbuf, errcap, err)
			return 0
		}
		list = append(list, device)
	}
	if enableShutdown {
		list = append(list, shutdown.NewDevice())
	}
	pages := &partitionSynICOverlay{ops: *pageOps, opaque: pageOpaque}
	lazy := &partitionLazyTimer{ops: *lazyOps, opaque: lazyOpaque}
	return createPartitionFull(ops, opaque, vpCount, heartbeatID, list, cpu, clock, autoOps, autoOpaque, true, pages, lazy.available, errbuf, errcap)
}

//export PoufPartitionShutdownSnapshot
func PoufPartitionShutdownSnapshot(handle C.uint64_t, generation C.uint64_t, output *C.uint64_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return partitionInstanceAccess(handle, errbuf, errcap, func(inst *nativePartition) error {
		if output == nil || inst.shutdown == nil {
			return errors.New("shutdown service is not configured")
		}
		if inst.p.Snapshot().Generation != uint64(generation) {
			return vmbus.ErrStaleGeneration
		}
		s := inst.shutdown.Snapshot()
		values := unsafe.Slice(output, 5)
		values[0], values[1], values[3], values[4] = C.uint64_t(s.Opens), C.uint64_t(s.Negotiations), C.uint64_t(s.Requests), C.uint64_t(s.Acknowledgements)
		values[2] = 0
		if s.Active {
			values[2] = 1
		}
		return nil
	})
}

//export PoufPartitionShutdownRequest
func PoufPartitionShutdownRequest(handle C.uint64_t, generation C.uint64_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return partitionInstanceAccess(handle, errbuf, errcap, func(inst *nativePartition) error {
		if inst.shutdown == nil {
			return errors.New("shutdown service is not configured")
		}
		if inst.p.Snapshot().Generation != uint64(generation) {
			return vmbus.ErrStaleGeneration
		}
		return inst.shutdown.RequestPowerOff()
	})
}

//export PoufPartitionTimeSyncSnapshot
func PoufPartitionTimeSyncSnapshot(handle C.uint64_t, generation C.uint64_t, output *C.uint64_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return partitionInstanceAccess(handle, errbuf, errcap, func(inst *nativePartition) error {
		if output == nil || inst.timesync == nil {
			return errors.New("time synchronization is not configured")
		}
		if inst.p.Snapshot().Generation != uint64(generation) {
			return vmbus.ErrStaleGeneration
		}
		s := inst.timesync.Snapshot()
		values := unsafe.Slice(output, 5)
		values[0], values[1], values[3], values[4] = C.uint64_t(s.Opens), C.uint64_t(s.Negotiations), C.uint64_t(s.Requests), C.uint64_t(s.Replies)
		if s.Active {
			values[2] = 1
		} else {
			values[2] = 0
		}
		return nil
	})
}

//export PoufPartitionX64CPUID
func PoufPartitionX64CPUID(handle C.uint64_t, generation C.uint64_t, vp C.uint32_t, leaf C.uint32_t, out *C.uint32_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return partitionAccess(handle, errbuf, errcap, func(p *synic.Partition) error {
		if out == nil {
			return errors.New("missing CPUID output")
		}
		result, err := p.X64CPUID(uint64(generation), uint32(vp), uint32(leaf))
		if err == nil {
			values := unsafe.Slice(out, 4)
			for i := range result {
				values[i] = C.uint32_t(result[i])
			}
		}
		return err
	})
}

//export PoufPartitionTimerDeadline
func PoufPartitionTimerDeadline(handle C.uint64_t, generation C.uint64_t, ticks *C.uint64_t, armed *C.uint32_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return partitionAccess(handle, errbuf, errcap, func(p *synic.Partition) error {
		if ticks == nil || armed == nil {
			return synic.ErrConfig
		}
		deadline, active, err := p.NextSyntheticTimerDeadline(uint64(generation))
		if err != nil {
			return err
		}
		*ticks, *armed = 0, 0
		if active {
			*ticks, *armed = C.uint64_t(deadline), 1
		}
		return nil
	})
}

//export PoufPartitionTimerNextWake
func PoufPartitionTimerNextWake(handle C.uint64_t, generation C.uint64_t, maxPoll C.uint64_t, retry C.uint64_t, wake *C.uint64_t, armed *C.uint32_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return partitionAccess(handle, errbuf, errcap, func(p *synic.Partition) error {
		if wake == nil || armed == nil {
			return synic.ErrConfig
		}
		next, active, err := p.NextSyntheticTimerWake(uint64(generation), uint64(maxPoll), uint64(retry))
		if err != nil {
			return err
		}
		*wake = C.uint64_t(next)
		*armed = 0
		if active {
			*armed = 1
		}
		return nil
	})
}
