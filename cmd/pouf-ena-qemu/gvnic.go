// SPDX-License-Identifier: MIT OR Apache-2.0

package main

/*
#include <stdint.h>
#include "pouf_ena.h"
PoufENACallbacks *pouf_ena_callbacks_copy(const PoufENACallbacks *);
void pouf_ena_callbacks_free(PoufENACallbacks *);
*/
import "C"

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"unsafe"

	"pouf/internal/gce/gvnic"
)

// A single c-archive hosts ENA and gVNIC to avoid linking two Go runtimes into
// QEMU. The transports share the checked synchronous callback contract.
type gveTransport struct{ *transport }

var errGVESendRejected = errors.New("gVNIC network send rejected")

func (t *gveTransport) Notify(vector uint32) { t.transport.Notify(uint16(vector)) }

func (t *gveTransport) SendPacket(frame []byte) error {
	if err := t.transport.SendPacket(frame); err != nil {
		return fmt.Errorf("%w: %v", errGVESendRejected, err)
	}
	return nil
}

type gveInstance struct {
	mu        sync.Mutex
	transport *gveTransport
	regs      *gvnic.Registers
	bound     *gvnic.GQIManager
}

var gveHandles = struct {
	sync.Mutex
	next      uint64
	instances map[uint64]*gveInstance
}{next: 1, instances: make(map[uint64]*gveInstance)}

func acquireGVE(id uint64) *gveInstance {
	gveHandles.Lock()
	inst := gveHandles.instances[id]
	if inst != nil {
		inst.mu.Lock()
	}
	gveHandles.Unlock()
	return inst
}

func (i *gveInstance) bind() error {
	manager := i.regs.GQI()
	if manager == i.bound {
		return nil
	}
	if manager != nil {
		if err := manager.BindInterrupts(i.transport); err != nil {
			return err
		}
	}
	i.bound = manager
	return nil
}

//export PoufGVECreate
func PoufGVECreate(callbacks *C.PoufENACallbacks, mac *C.uint8_t, vectors C.uint32_t) C.uint64_t {
	if callbacks == nil || mac == nil {
		return 0
	}
	copyCB := C.pouf_ena_callbacks_copy(callbacks)
	if copyCB == nil {
		return 0
	}
	tr := &gveTransport{transport: &transport{callbacks: copyCB}}
	var address [6]byte
	copy(address[:], unsafe.Slice((*byte)(unsafe.Pointer(mac)), 6))
	regs, err := gvnic.NewRegisters(tr, 4096, address)
	if err == nil && os.Getenv("POUF_TEST_GVNIC_QPL_ONLY") == "1" {
		err = regs.SetQPLOnly()
	}
	if err == nil {
		err = regs.EnableGQI(uint32(vectors))
	}
	if err != nil {
		C.pouf_ena_callbacks_free(copyCB)
		return 0
	}
	inst := &gveInstance{transport: tr, regs: regs}
	gveHandles.Lock()
	id := gveHandles.next
	if id == 0 {
		gveHandles.Unlock()
		C.pouf_ena_callbacks_free(copyCB)
		return 0
	}
	gveHandles.next++
	gveHandles.instances[id] = inst
	gveHandles.Unlock()
	return C.uint64_t(id)
}

//export PoufGVEDestroy
func PoufGVEDestroy(handle C.uint64_t) C.int {
	gveHandles.Lock()
	inst := gveHandles.instances[uint64(handle)]
	if inst == nil {
		gveHandles.Unlock()
		return -1
	}
	inst.mu.Lock()
	delete(gveHandles.instances, uint64(handle))
	gveHandles.Unlock()
	inst.regs.Reset()
	C.pouf_ena_callbacks_free(inst.transport.callbacks)
	inst.mu.Unlock()
	return 0
}

//export PoufGVERead
func PoufGVERead(handle C.uint64_t, offset C.uint32_t, size C.uint32_t, output *C.uint32_t) C.int {
	if output == nil {
		return -1
	}
	inst := acquireGVE(uint64(handle))
	if inst == nil {
		return -1
	}
	defer inst.mu.Unlock()
	var value uint32
	var err error
	switch size {
	case 1:
		var v uint8
		v, err = inst.regs.Read8(uint32(offset))
		value = uint32(v)
	case 2:
		var v uint16
		v, err = inst.regs.Read16(uint32(offset))
		value = uint32(v)
	case 4:
		value, err = inst.regs.Read32(uint32(offset))
	default:
		return -1
	}
	if err != nil {
		return -1
	}
	*output = C.uint32_t(value)
	return 0
}

//export PoufGVEWrite
func PoufGVEWrite(handle C.uint64_t, offset C.uint32_t, size C.uint32_t, value C.uint32_t) C.int {
	inst := acquireGVE(uint64(handle))
	if inst == nil {
		return -1
	}
	defer inst.mu.Unlock()
	var err error
	switch size {
	case 1:
		if value > 0xff {
			return -1
		}
		err = inst.regs.Write8(uint32(offset), uint8(value))
	case 2:
		if value > 0xffff {
			return -1
		}
		err = inst.regs.Write16(uint32(offset), uint16(value))
	case 4:
		err = inst.regs.Write32(uint32(offset), uint32(value))
	default:
		return -1
	}
	if err != nil || inst.bind() != nil {
		return -1
	}
	return 0
}

//export PoufGVEDoorbell
func PoufGVEDoorbell(handle C.uint64_t, index C.uint32_t, value C.uint32_t) C.int {
	inst := acquireGVE(uint64(handle))
	if inst == nil {
		return -1
	}
	defer inst.mu.Unlock()
	m := inst.regs.GQI()
	if m == nil {
		return -1
	}
	var err error
	if m.IsInterruptDoorbell(uint32(index)) {
		err = m.InterruptDoorbell(uint32(index), uint32(value))
	} else {
		err = m.QueueDoorbell(uint32(index), uint32(value), inst.transport)
	}
	if err != nil {
		if os.Getenv("POUF_GVE_TRACE") != "" {
			fmt.Fprintf(os.Stderr, "gve doorbell %d value %d: %v\n", index, value, err)
		}
		if errors.Is(err, errGVESendRejected) {
			return -3
		}
		if !m.IsInterruptDoorbell(uint32(index)) && m.TXCompletionPending() {
			return -2
		}
		return -1
	}
	return 0
}

//export PoufGVEPumpTX
func PoufGVEPumpTX(handle C.uint64_t) C.int {
	inst := acquireGVE(uint64(handle))
	if inst == nil {
		return -1
	}
	defer inst.mu.Unlock()
	m := inst.regs.GQI()
	if m == nil {
		return -1
	}
	if err := m.PumpTX(inst.transport); err != nil {
		if errors.Is(err, errGVESendRejected) {
			return -3
		}
		if m.TXCompletionPending() {
			return -2
		}
		return -1
	}
	return 0
}

//export PoufGVEReceive
func PoufGVEReceive(handle C.uint64_t, data unsafe.Pointer, size C.size_t, accepted *C.int) C.int {
	if accepted == nil {
		return -1
	}
	*accepted = 0
	if data == nil || size == 0 {
		return -1
	}
	inst := acquireGVE(uint64(handle))
	if inst == nil {
		return -1
	}
	defer inst.mu.Unlock()
	m := inst.regs.GQI()
	if m == nil {
		return -1
	}
	if size > 65535 {
		if m.DropOversize() {
			*accepted = 1
			return 0
		}
		return -1
	}
	ok, err := m.Receive(C.GoBytes(data, C.int(size)))
	if ok {
		*accepted = 1
	}
	if err != nil {
		return -1
	}
	return 0
}

//export PoufGVERetryRX
func PoufGVERetryRX(handle C.uint64_t) C.int {
	inst := acquireGVE(uint64(handle))
	if inst == nil {
		return -1
	}
	defer inst.mu.Unlock()
	m := inst.regs.GQI()
	if m == nil || m.RetryRX() != nil {
		return -1
	}
	return 0
}

//export PoufGVESetLink
func PoufGVESetLink(handle C.uint64_t, up C.int) C.int {
	inst := acquireGVE(uint64(handle))
	if inst == nil {
		return -1
	}
	defer inst.mu.Unlock()
	if inst.regs.SetLink(up != 0) {
		if manager := inst.regs.GQI(); manager != nil {
			if vector, ok := manager.ManagementVector(); ok {
				inst.transport.Notify(vector)
			}
		}
	}
	return 0
}

//export PoufGVEReset
func PoufGVEReset(handle C.uint64_t) C.int {
	inst := acquireGVE(uint64(handle))
	if inst == nil {
		return -1
	}
	defer inst.mu.Unlock()
	inst.regs.Reset()
	inst.bound = nil
	return 0
}

//export PoufGVEStatsInterval
func PoufGVEStatsInterval(handle C.uint64_t) C.uint64_t {
	inst := acquireGVE(uint64(handle))
	if inst == nil {
		return 0
	}
	defer inst.mu.Unlock()
	if m := inst.regs.GQI(); m != nil {
		return C.uint64_t(m.StatsInterval())
	}
	return 0
}

//export PoufGVERefreshStats
func PoufGVERefreshStats(handle C.uint64_t) C.int {
	inst := acquireGVE(uint64(handle))
	if inst == nil {
		return -1
	}
	defer inst.mu.Unlock()
	if m := inst.regs.GQI(); m != nil && m.RefreshStats() == nil {
		return 0
	}
	return -1
}
