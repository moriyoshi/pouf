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
	"os"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"pouf/internal/hyperv/kvp"
	"pouf/internal/hyperv/shutdown"
	"pouf/internal/hyperv/synic"
	"pouf/internal/hyperv/timesync"
	"pouf/internal/hyperv/vmbus"
)

type partitionMemory struct {
	ops    C.PoufPartitionOps
	opaque unsafe.Pointer
}

func partitionCallbackError(name string, rc C.int) error {
	if rc != C.POUF_IO_OK {
		return fmt.Errorf("partition %s callback: %d", name, int(rc))
	}
	return nil
}
func (m *partitionMemory) Validate(gpa, size uint64) error {
	return partitionCallbackError("validate", C.pouf_partition_validate(&m.ops, m.opaque, C.uint64_t(gpa), C.uint64_t(size)))
}
func (m *partitionMemory) Read(gpa uint64, dst []byte) error {
	if len(dst) == 0 {
		return m.Validate(gpa, 0)
	}
	return partitionCallbackError("read", C.pouf_partition_read(&m.ops, m.opaque, C.uint64_t(gpa), (*C.uint8_t)(unsafe.Pointer(&dst[0])), C.size_t(len(dst))))
}
func (m *partitionMemory) Write(gpa uint64, src []byte) error {
	if len(src) == 0 {
		return m.Validate(gpa, 0)
	}
	return partitionCallbackError("write", C.pouf_partition_write(&m.ops, m.opaque, C.uint64_t(gpa), (*C.uint8_t)(unsafe.Pointer(&src[0])), C.size_t(len(src))))
}
func (m *partitionMemory) Load32(gpa uint64) (uint32, error) {
	var value C.uint32_t
	rc := C.pouf_partition_load32(&m.ops, m.opaque, C.uint64_t(gpa), &value)
	return uint32(value), partitionCallbackError("load32", rc)
}
func (m *partitionMemory) Store32(gpa uint64, value uint32) error {
	return partitionCallbackError("store32", C.pouf_partition_store32(&m.ops, m.opaque, C.uint64_t(gpa), C.uint32_t(value)))
}
func (m *partitionMemory) Or32(gpa uint64, mask uint32) (uint32, error) {
	var value C.uint32_t
	rc := C.pouf_partition_or32(&m.ops, m.opaque, C.uint64_t(gpa), C.uint32_t(mask), &value)
	return uint32(value), partitionCallbackError("or32", rc)
}
func (m *partitionMemory) Inject(vp uint32, vector uint8) (bool, error) {
	rc := C.pouf_partition_inject(&m.ops, m.opaque, C.uint32_t(vp), C.uint8_t(vector))
	if rc == C.POUF_IO_AGAIN {
		return false, nil
	}
	return rc == C.POUF_IO_OK, partitionCallbackError("inject", rc)
}

type nativePartition struct {
	mu            sync.Mutex
	p             *synic.Partition
	kvp           *kvp.Device
	timesync      *timesync.Device
	shutdown      *shutdown.Device
	kvpRequest    *nativeKVPRequest
	nextKVPToken  uint64
	pump          *nativeTimerPump
	nextPumpToken uint64
	closed        bool
}

var partitionRegistry = struct {
	sync.Mutex
	next uint64
	all  map[uint64]*nativePartition
}{all: map[uint64]*nativePartition{}}

func partitionFind(handle uint64) *nativePartition {
	partitionRegistry.Lock()
	defer partitionRegistry.Unlock()
	return partitionRegistry.all[handle]
}

func partitionResult(err error, errbuf *C.char, errcap C.size_t) C.int {
	diagnostic(errbuf, errcap, err)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, vmbus.ErrStaleGeneration):
		return C.POUF_PARTITION_STALE
	case errors.Is(err, synic.ErrConfig):
		return C.POUF_PARTITION_BAD_REGISTER
	case errors.Is(err, synic.ErrHypercallMemory):
		return C.POUF_PARTITION_GUEST_MEMORY
	case errors.Is(err, synic.ErrHypercallInstruction):
		return C.POUF_PARTITION_BAD_INSTRUCTION
	default:
		return -1
	}
}

func partitionInstanceAccess(handle C.uint64_t, errbuf *C.char, errcap C.size_t, fn func(*nativePartition) error) C.int {
	inst := partitionFind(uint64(handle))
	if inst == nil {
		return partitionResult(errors.New("invalid partition handle"), errbuf, errcap)
	}
	inst.mu.Lock()
	defer inst.mu.Unlock()
	if inst.closed {
		return partitionResult(errors.New("closed partition"), errbuf, errcap)
	}
	return partitionResult(fn(inst), errbuf, errcap)
}
func partitionAccess(handle C.uint64_t, errbuf *C.char, errcap C.size_t, fn func(*synic.Partition) error) C.int {
	return partitionInstanceAccess(handle, errbuf, errcap, func(inst *nativePartition) error { return fn(inst.p) })
}

//export PoufPartitionCreate
func PoufPartitionCreate(ops *C.PoufPartitionOps, opaque unsafe.Pointer, vpCount C.uint32_t, heartbeatID *C.uint8_t, errbuf *C.char, errcap C.size_t) C.uint64_t {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return createPartition(ops, opaque, vpCount, heartbeatID, nil, nil, nil, errbuf, errcap)
}

func createPartition(ops *C.PoufPartitionOps, opaque unsafe.Pointer, vpCount C.uint32_t, heartbeatID *C.uint8_t, devices []vmbus.AdapterDevice, cpu *partitionCPU, clock *partitionClock, errbuf *C.char, errcap C.size_t) C.uint64_t {
	return createPartitionWithAutoEOI(ops, opaque, vpCount, heartbeatID, devices, cpu, clock, nil, nil, false, errbuf, errcap)
}

func createPartitionWithAutoEOI(ops *C.PoufPartitionOps, opaque unsafe.Pointer, vpCount C.uint32_t, heartbeatID *C.uint8_t, devices []vmbus.AdapterDevice, cpu *partitionCPU, clock *partitionClock, autoOps *C.PoufPartitionAutoEOIOps, autoOpaque unsafe.Pointer, timers bool, errbuf *C.char, errcap C.size_t) C.uint64_t {
	return createPartitionFull(ops, opaque, vpCount, heartbeatID, devices, cpu, clock, autoOps, autoOpaque, timers, nil, nil, errbuf, errcap)
}

func createPartitionFull(ops *C.PoufPartitionOps, opaque unsafe.Pointer, vpCount C.uint32_t, heartbeatID *C.uint8_t, devices []vmbus.AdapterDevice, cpu *partitionCPU, clock *partitionClock, autoOps *C.PoufPartitionAutoEOIOps, autoOpaque unsafe.Pointer, timers bool, pageOverlay synic.SynICPageOverlay, lazyAvailable func(uint32) (bool, error), errbuf *C.char, errcap C.size_t) C.uint64_t {
	diagnostic(errbuf, errcap, nil)
	if ops == nil || C.pouf_partition_ops_valid(ops) == 0 || heartbeatID == nil {
		diagnostic(errbuf, errcap, errors.New("invalid partition ABI or heartbeat instance"))
		return 0
	}
	var id vmbus.GUID
	copy(id[:], unsafe.Slice((*byte)(unsafe.Pointer(heartbeatID)), len(id)))
	m := &partitionMemory{ops: *ops, opaque: opaque}
	var injector synic.Injector = m
	if autoOps != nil {
		injector = &partitionAutoEOIInjector{partitionMemory: m, ops: *autoOps, opaque: autoOpaque}
	}
	cfg := synic.PartitionConfig{Memory: m, Injector: injector, VPCount: uint32(vpCount), HeartbeatInstance: id, Devices: devices, SyntheticTimers: timers}
	cfg.SynICPageOverlay = pageOverlay
	// Content-swapping frontends can opt into rejecting GPADL aliases. Other
	// native API clients may provide real mappings with different semantics.
	cfg.RejectGPADLOverlayAliases = os.Getenv("POUF_REJECT_GPADL_OVERLAY_ALIASES") == "1" && (pageOverlay != nil || cpu != nil)
	cfg.LazyTimerVPAvailable = lazyAvailable
	if cpu != nil {
		cfg.HypercallOverlay, cfg.VPAssistOverlay = cpu, cpu
	}
	if clock != nil {
		cfg.ReferenceCounter = clock.read
	}
	p, err := synic.NewPartition(cfg)
	if err != nil {
		diagnostic(errbuf, errcap, err)
		return 0
	}
	partitionRegistry.Lock()
	defer partitionRegistry.Unlock()
	if partitionRegistry.next == ^uint64(0) {
		diagnostic(errbuf, errcap, errors.New("partition handle space exhausted"))
		return 0
	}
	partitionRegistry.next++
	inst := &nativePartition{p: p}
	for _, device := range devices {
		if k, ok := device.(*kvp.Device); ok {
			inst.kvp = k
		}
		if ts, ok := device.(*timesync.Device); ok {
			inst.timesync = ts
		}
		if sd, ok := device.(*shutdown.Device); ok {
			inst.shutdown = sd
		}
	}
	partitionRegistry.all[partitionRegistry.next] = inst
	return C.uint64_t(partitionRegistry.next)
}

//export PoufPartitionKVPSnapshot
func PoufPartitionKVPSnapshot(handle C.uint64_t, generation C.uint64_t, out *C.uint64_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return partitionInstanceAccess(handle, errbuf, errcap, func(inst *nativePartition) error {
		if out == nil || inst.kvp == nil {
			return errors.New("KVP snapshot unavailable")
		}
		if inst.p.Snapshot().Generation != uint64(generation) {
			return vmbus.ErrStaleGeneration
		}
		s := inst.kvp.Snapshot()
		values := unsafe.Slice(out, 5)
		values[0], values[1], values[3], values[4] = C.uint64_t(s.Opens), C.uint64_t(s.Negotiations), C.uint64_t(s.Requests), C.uint64_t(s.Replies)
		values[2] = 0
		if s.Active {
			values[2] = 1
		}
		return nil
	})
}

//export PoufPartitionReadMSR
func PoufPartitionReadMSR(handle C.uint64_t, generation C.uint64_t, vp C.uint32_t, reg C.uint32_t, out *C.uint64_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return partitionAccess(handle, errbuf, errcap, func(p *synic.Partition) error {
		if out == nil {
			return errors.New("missing register output")
		}
		value, err := p.ReadMSR(uint64(generation), uint32(vp), uint32(reg))
		if err == nil {
			*out = C.uint64_t(value)
		}
		return err
	})
}

//export PoufPartitionWriteMSR
func PoufPartitionWriteMSR(handle C.uint64_t, generation C.uint64_t, vp C.uint32_t, reg C.uint32_t, value C.uint64_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return partitionAccess(handle, errbuf, errcap, func(p *synic.Partition) error {
		return p.WriteMSR(uint64(generation), uint32(vp), uint32(reg), uint64(value))
	})
}

//export PoufPartitionHypercall
func PoufPartitionHypercall(handle C.uint64_t, generation C.uint64_t, vp C.uint32_t, control C.uint64_t, input C.uint64_t, status *C.uint16_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return partitionAccess(handle, errbuf, errcap, func(p *synic.Partition) error {
		if status == nil {
			return errors.New("missing hypercall status output")
		}
		result, err := p.Hypercall(uint64(generation), uint32(vp), uint64(control), uint64(input))
		if err == nil {
			*status = C.uint16_t(result)
		}
		return err
	})
}

//export PoufPartitionHeartbeatSnapshot
func PoufPartitionHeartbeatSnapshot(handle C.uint64_t, generation C.uint64_t, out *C.uint64_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return partitionAccess(handle, errbuf, errcap, func(p *synic.Partition) error {
		if out == nil {
			return errors.New("missing heartbeat snapshot output")
		}
		snapshot := p.Snapshot()
		if snapshot.Generation != uint64(generation) {
			return vmbus.ErrStaleGeneration
		}
		values := unsafe.Slice(out, 4)
		var negotiated, alive C.uint64_t
		if snapshot.Heartbeat.Negotiated {
			negotiated = 1
		}
		if snapshot.Heartbeat.Alive {
			alive = 1
		}
		values[0], values[1] = negotiated, alive
		values[2], values[3] = C.uint64_t(snapshot.Heartbeat.RequestsSent), C.uint64_t(snapshot.Heartbeat.Replies)
		return nil
	})
}

//export PoufPartitionTick
func PoufPartitionTick(handle C.uint64_t, generation C.uint64_t, nanoseconds C.int64_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return partitionAccess(handle, errbuf, errcap, func(p *synic.Partition) error {
		if nanoseconds < 0 {
			return errors.New("negative virtual clock")
		}
		return p.Tick(uint64(generation), time.Unix(0, int64(nanoseconds)))
	})
}

//export PoufPartitionReset
func PoufPartitionReset(handle C.uint64_t, generation *C.uint64_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return partitionInstanceAccess(handle, errbuf, errcap, func(inst *nativePartition) error {
		if generation == nil {
			return errors.New("missing generation output")
		}
		if inst.pump != nil {
			return errors.New("close timer pump before partition reset")
		}
		inst.cancelKVPRequest()
		value, err := inst.p.Reset()
		*generation = C.uint64_t(value)
		return err
	})
}

//export PoufPartitionClose
func PoufPartitionClose(handle C.uint64_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	inst := partitionFind(uint64(handle))
	if inst == nil {
		return partitionResult(errors.New("invalid partition handle"), errbuf, errcap)
	}
	inst.mu.Lock()
	defer inst.mu.Unlock()
	if inst.closed {
		return partitionResult(errors.New("closed partition"), errbuf, errcap)
	}
	if inst.pump != nil {
		return partitionResult(errors.New("close timer pump before partition close"), errbuf, errcap)
	}
	inst.cancelKVPRequest()
	if _, err := inst.p.Reset(); err != nil {
		return partitionResult(err, errbuf, errcap)
	}
	inst.closed = true
	partitionRegistry.Lock()
	delete(partitionRegistry.all, uint64(handle))
	partitionRegistry.Unlock()
	return partitionResult(nil, errbuf, errcap)
}
