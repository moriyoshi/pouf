// SPDX-License-Identifier: MIT OR Apache-2.0

// Command pouf-ena-qemu provides an experimental in-process C ABI for ENA.
// It is not a QEMU device and is not a complete ENA implementation.
package main

/*
#include <stdint.h>
#include <stdlib.h>
#include "pouf_ena.h"
PoufENACallbacks *pouf_ena_callbacks_copy(const PoufENACallbacks *);
void pouf_ena_callbacks_free(PoufENACallbacks *);
int pouf_ena_read(PoufENACallbacks *, uint64_t, void *, size_t);
int pouf_ena_write(PoufENACallbacks *, uint64_t, const void *, size_t);
int pouf_ena_send(PoufENACallbacks *, const void *, size_t);
void pouf_ena_irq(PoufENACallbacks *, uint16_t);
*/
import "C"

import (
	"errors"
	"sync"
	"unsafe"

	"pouf/internal/nitro/ena"
)

var errCallback = errors.New("network transport callback failed")
var errSendRejected = errors.New("network transport send rejected")

type transport struct{ callbacks *C.PoufENACallbacks }

func (t *transport) ReadGuest(address uint64, data []byte) error {
	if len(data) == 0 || len(data) > 65536 {
		return errCallback
	}
	if C.pouf_ena_read(t.callbacks, C.uint64_t(address), unsafe.Pointer(&data[0]), C.size_t(len(data))) != 0 {
		return errCallback
	}
	return nil
}
func (t *transport) WriteGuest(address uint64, data []byte) error {
	if len(data) == 0 || len(data) > 65536 {
		return errCallback
	}
	if C.pouf_ena_write(t.callbacks, C.uint64_t(address), unsafe.Pointer(&data[0]), C.size_t(len(data))) != 0 {
		return errCallback
	}
	return nil
}
func (t *transport) SendPacket(data []byte) error {
	if len(data) == 0 || len(data) > 65535 {
		return errCallback
	}
	if C.pouf_ena_send(t.callbacks, unsafe.Pointer(&data[0]), C.size_t(len(data))) != 0 {
		return errSendRejected
	}
	return nil
}
func (t *transport) Notify(vector uint16) { C.pouf_ena_irq(t.callbacks, C.uint16_t(vector)) }

type instance struct {
	mu        sync.Mutex
	transport *transport
	regs      *ena.Registers
}

var handles = struct {
	sync.Mutex
	next      uint64
	instances map[uint64]*instance
}{next: 1, instances: make(map[uint64]*instance)}

// acquire locks the instance before dropping the registry lock, so destruction
// cannot free callback storage while an ABI call is active.
func acquire(id uint64) *instance {
	handles.Lock()
	inst := handles.instances[id]
	if inst != nil {
		inst.mu.Lock()
	}
	handles.Unlock()
	return inst
}

//export PoufENACreate
func PoufENACreate(callbacks *C.PoufENACallbacks, mac *C.uint8_t, vectors C.uint32_t) C.uint64_t {
	if callbacks == nil || mac == nil {
		return 0
	}
	copyCB := C.pouf_ena_callbacks_copy(callbacks)
	if copyCB == nil {
		return 0
	}
	tr := &transport{callbacks: copyCB}
	var address [6]byte
	copy(address[:], unsafe.Slice((*byte)(unsafe.Pointer(mac)), 6))
	regs, err := ena.NewRegisters(tr, address, tr)
	if err == nil {
		err = regs.EnableIO(tr, uint32(vectors))
	}
	if err != nil {
		C.pouf_ena_callbacks_free(copyCB)
		return 0
	}
	inst := &instance{transport: tr, regs: regs}
	handles.Lock()
	id := handles.next
	if id == 0 {
		handles.Unlock()
		C.pouf_ena_callbacks_free(copyCB)
		return 0
	}
	handles.next++
	handles.instances[id] = inst
	handles.Unlock()
	return C.uint64_t(id)
}

//export PoufENADestroy
func PoufENADestroy(handle C.uint64_t) C.int {
	handles.Lock()
	inst := handles.instances[uint64(handle)]
	if inst == nil {
		handles.Unlock()
		return -1
	}
	inst.mu.Lock()
	delete(handles.instances, uint64(handle))
	handles.Unlock()
	inst.regs.Reset()
	C.pouf_ena_callbacks_free(inst.transport.callbacks)
	inst.mu.Unlock()
	return 0
}

//export PoufENARead32
func PoufENARead32(handle C.uint64_t, offset C.uint32_t, output *C.uint32_t) C.int {
	if output == nil {
		return -1
	}
	inst := acquire(uint64(handle))
	if inst == nil {
		return -1
	}
	defer inst.mu.Unlock()
	v, err := inst.regs.Read32(uint32(offset))
	if err != nil {
		return -1
	}
	*output = C.uint32_t(v)
	return 0
}

//export PoufENAWrite32
func PoufENAWrite32(handle C.uint64_t, offset C.uint32_t, value C.uint32_t) C.int {
	inst := acquire(uint64(handle))
	if inst == nil {
		return -1
	}
	defer inst.mu.Unlock()
	return C.int(writeStatus(inst.regs, uint32(offset), inst.regs.Write32(uint32(offset), uint32(value))))
}

// writeStatus maps a register write result to the ABI status. An SQ doorbell
// on any implemented queue ID reports -2 while its completion is pending.
func writeStatus(regs *ena.Registers, offset uint32, err error) int {
	if err == nil {
		return 0
	}
	if errors.Is(err, errSendRejected) {
		return -3
	}
	if id, ok := ena.SQDoorbellQueue(offset); ok && regs.IOPending(id) {
		return -2
	}
	return -1
}

// PoufENADoorbellQueue returns the queue ID addressed by an SQ doorbell
// offset, or -1 for any other offset. It needs no handle.
//
//export PoufENADoorbellQueue
func PoufENADoorbellQueue(offset C.uint32_t) C.int {
	if id, ok := ena.SQDoorbellQueue(uint32(offset)); ok {
		return C.int(id)
	}
	return -1
}

//export PoufENAReceive
func PoufENAReceive(handle C.uint64_t, queue C.uint16_t, data unsafe.Pointer, size C.size_t, accepted *C.int) C.int {
	if accepted == nil {
		return -1
	}
	*accepted = 0
	if data == nil || size == 0 {
		return -1
	}
	inst := acquire(uint64(handle))
	if inst == nil {
		return -1
	}
	defer inst.mu.Unlock()
	if size > 65535 {
		if inst.regs.DropOversize() {
			*accepted = 1
			return 0
		}
		return -1
	}
	packet := C.GoBytes(data, C.int(size))
	ok, err := inst.regs.Receive(uint16(queue), packet)
	if ok {
		*accepted = 1
	}
	if err != nil {
		return -1
	}
	return 0
}

//export PoufENAReceiveAuto
func PoufENAReceiveAuto(handle C.uint64_t, data unsafe.Pointer, size C.size_t, queue *C.uint16_t, accepted *C.int) C.int {
	if accepted == nil || queue == nil {
		return -1
	}
	*accepted, *queue = 0, 0
	if data == nil || size == 0 {
		return -1
	}
	inst := acquire(uint64(handle))
	if inst == nil {
		return -1
	}
	defer inst.mu.Unlock()
	if size > 65535 {
		if inst.regs.DropOversize() {
			*accepted = 1
			return 0
		}
		return -1
	}
	id, ok, err := inst.regs.ReceiveAuto(C.GoBytes(data, C.int(size)))
	*queue = C.uint16_t(id)
	if ok {
		*accepted = 1
	}
	if err != nil {
		return -1
	}
	return 0
}

//export PoufENARetryIO
func PoufENARetryIO(handle C.uint64_t, queue C.uint16_t) C.int {
	inst := acquire(uint64(handle))
	if inst == nil {
		return -1
	}
	defer inst.mu.Unlock()
	if inst.regs.RetryIO(uint16(queue)) != nil {
		return -1
	}
	return 0
}

//export PoufENAPumpCompletions
func PoufENAPumpCompletions(handle C.uint64_t) C.int {
	inst := acquire(uint64(handle))
	if inst == nil {
		return -1
	}
	defer inst.mu.Unlock()
	if inst.regs.PumpCompletions() != nil {
		return -2
	}
	return 0
}

//export PoufENASetLink
func PoufENASetLink(handle C.uint64_t, up C.int) C.int {
	inst := acquire(uint64(handle))
	if inst == nil {
		return -1
	}
	defer inst.mu.Unlock()
	if inst.regs.SetLink(up != 0) != nil {
		return -1
	}
	return 0
}

//export PoufENAKeepAliveTick
func PoufENAKeepAliveTick(handle C.uint64_t) C.int {
	inst := acquire(uint64(handle))
	if inst == nil {
		return -1
	}
	defer inst.mu.Unlock()
	if inst.regs.KeepAliveTick() != nil {
		return -1
	}
	return 0
}

//export PoufENAPumpTX
func PoufENAPumpTX(handle C.uint64_t) C.int {
	inst := acquire(uint64(handle))
	if inst == nil {
		return -1
	}
	defer inst.mu.Unlock()
	if err := inst.regs.PumpTX(); err != nil {
		if errors.Is(err, errSendRejected) {
			return -3
		}
		if inst.regs.TXCompletionPending() {
			return -2
		}
		return -1
	}
	return 0
}

//export PoufENAReset
func PoufENAReset(handle C.uint64_t) C.int {
	inst := acquire(uint64(handle))
	if inst == nil {
		return -1
	}
	defer inst.mu.Unlock()
	inst.regs.Reset()
	return 0
}

func main() {}
