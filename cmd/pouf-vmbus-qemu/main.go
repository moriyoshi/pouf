// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && cgo

// A c-archive consumed by the optional QEMU VMBus devices. This is not a CLI.
package main

/*
#include "pouf_vmbus.h"
*/
import "C"

import (
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"pouf/internal/hyperv/vmbus"
)

type nativeTransport struct {
	ops    C.PoufVMBusOps
	opaque unsafe.Pointer
}

func (n *nativeTransport) Channel(id uint32) (vmbus.ChannelInfo, error) {
	if id != 1 {
		return vmbus.ChannelInfo{}, vmbus.ErrClosed
	}
	var generation C.uint64_t
	var open C.uint32_t
	rc := C.pouf_call_info(&n.ops, n.opaque, &generation, &open)
	if rc != 0 {
		return vmbus.ChannelInfo{}, fmt.Errorf("QEMU channel info: %d", rc)
	}
	return vmbus.ChannelInfo{ID: 1, Generation: uint64(generation), Open: open != 0}, nil
}
func (n *nativeTransport) Send(id uint32, p vmbus.Packet) (*vmbus.Event, error) {
	if id != 1 {
		return nil, vmbus.ErrClosed
	}
	if len(p.Data) == 0 || len(p.Data) > 72 {
		return nil, fmt.Errorf("invalid heartbeat send size")
	}
	rc := C.pouf_call_send(&n.ops, n.opaque, C.uint16_t(p.Type), C.uint16_t(p.Flags), C.uint64_t(p.TransactionID), (*C.uint8_t)(unsafe.Pointer(&p.Data[0])), C.size_t(len(p.Data)))
	switch rc {
	case C.POUF_IO_OK:
		return nil, nil
	case C.POUF_IO_AGAIN:
		return nil, vmbus.ErrFull
	case C.POUF_IO_CLOSED:
		return nil, vmbus.ErrClosed
	default:
		return nil, fmt.Errorf("QEMU heartbeat send: %d", rc)
	}
}
func (n *nativeTransport) Receive(id uint32) (vmbus.Packet, *vmbus.Event, error) {
	if id != 1 {
		return vmbus.Packet{}, nil, vmbus.ErrClosed
	}
	data := make([]byte, 72)
	var typ, flags C.uint16_t
	var transaction C.uint64_t
	var size C.size_t
	rc := C.pouf_call_receive(&n.ops, n.opaque, &typ, &flags, &transaction, (*C.uint8_t)(unsafe.Pointer(&data[0])), 72, &size)
	switch rc {
	case C.POUF_IO_AGAIN:
		return vmbus.Packet{}, nil, vmbus.ErrEmpty
	case C.POUF_IO_CLOSED:
		return vmbus.Packet{}, nil, vmbus.ErrClosed
	case C.POUF_IO_OK:
		if size > 72 {
			return vmbus.Packet{}, nil, fmt.Errorf("QEMU heartbeat receive size exceeds capacity")
		}
		return vmbus.Packet{Type: uint16(typ), Flags: uint16(flags), TransactionID: uint64(transaction), Data: data[:int(size)]}, nil, nil
	default:
		return vmbus.Packet{}, nil, fmt.Errorf("QEMU heartbeat receive: %d", rc)
	}
}

type instance struct {
	mu      sync.Mutex
	service *vmbus.HeartbeatService
	closed  bool
}

var registry = struct {
	sync.Mutex
	next      uint64
	instances map[uint64]*instance
}{instances: map[uint64]*instance{}}

func diagnostic(dst *C.char, capacity C.size_t, err error) {
	if dst == nil || capacity == 0 || capacity > 4096 {
		return
	}
	out := unsafe.Slice((*byte)(unsafe.Pointer(dst)), int(capacity))
	text := ""
	if err != nil {
		text = err.Error()
	}
	count := min(len(text), len(out)-1)
	copy(out, text[:count])
	out[count] = 0
}
func find(handle uint64) *instance {
	registry.Lock()
	defer registry.Unlock()
	return registry.instances[handle]
}

//export PoufHeartbeatCreate
func PoufHeartbeatCreate(ops *C.PoufVMBusOps, opaque unsafe.Pointer, errbuf *C.char, errcap C.size_t) C.uint64_t {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	diagnostic(errbuf, errcap, nil)
	if ops == nil || C.pouf_ops_valid(ops) == 0 {
		diagnostic(errbuf, errcap, fmt.Errorf("invalid Pouf VMBus ABI or callbacks"))
		return 0
	}
	native := &nativeTransport{ops: *ops, opaque: opaque}
	service, err := vmbus.NewHeartbeatService(vmbus.HeartbeatServiceConfig{Transport: native, Channel: 1})
	if err != nil {
		diagnostic(errbuf, errcap, err)
		return 0
	}
	registry.Lock()
	defer registry.Unlock()
	if registry.next == ^uint64(0) {
		diagnostic(errbuf, errcap, fmt.Errorf("Pouf handle space exhausted"))
		return 0
	}
	registry.next++
	registry.instances[registry.next] = &instance{service: service}
	return C.uint64_t(registry.next)
}
func access(handle C.uint64_t, errbuf *C.char, errcap C.size_t, operation func(*instance) error) C.int {
	diagnostic(errbuf, errcap, nil)
	inst := find(uint64(handle))
	if inst == nil {
		diagnostic(errbuf, errcap, fmt.Errorf("closed or invalid Pouf handle"))
		return -1
	}
	inst.mu.Lock()
	defer inst.mu.Unlock()
	if inst.closed {
		diagnostic(errbuf, errcap, fmt.Errorf("closed Pouf handle"))
		return -1
	}
	if err := operation(inst); err != nil {
		diagnostic(errbuf, errcap, err)
		return -1
	}
	return 0
}

//export PoufHeartbeatTick
func PoufHeartbeatTick(handle C.uint64_t, nanoseconds C.int64_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return access(handle, errbuf, errcap, func(inst *instance) error {
		if nanoseconds < 0 {
			return fmt.Errorf("negative virtual clock")
		}
		events, err := inst.service.Step(time.Unix(0, int64(nanoseconds)))
		if len(events) != 0 {
			return errors.Join(err, fmt.Errorf("native QEMU transport unexpectedly returned external events"))
		}
		return err
	})
}

//export PoufHeartbeatReset
func PoufHeartbeatReset(handle C.uint64_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return access(handle, errbuf, errcap, func(inst *instance) error { inst.service.Reset(); return nil })
}

//export PoufHeartbeatSnapshot
func PoufHeartbeatSnapshot(handle C.uint64_t, out *C.char, capacity C.size_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return access(handle, errbuf, errcap, func(inst *instance) error {
		if out == nil || capacity == 0 || capacity > 4096 {
			return fmt.Errorf("invalid snapshot buffer")
		}
		raw, err := json.Marshal(inst.service.Snapshot())
		if err != nil {
			return err
		}
		if len(raw)+1 > int(capacity) {
			return fmt.Errorf("snapshot buffer too small")
		}
		dst := unsafe.Slice((*byte)(unsafe.Pointer(out)), int(capacity))
		copy(dst, raw)
		dst[len(raw)] = 0
		return nil
	})
}

//export PoufHeartbeatClose
func PoufHeartbeatClose(handle C.uint64_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	registry.Lock()
	inst := registry.instances[uint64(handle)]
	delete(registry.instances, uint64(handle))
	registry.Unlock()
	if inst == nil {
		return -1
	}
	inst.mu.Lock()
	defer inst.mu.Unlock()
	inst.closed = true
	inst.service.Reset()
	return 0
}
func main() {}
