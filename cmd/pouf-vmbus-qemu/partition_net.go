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
	"unsafe"

	"pouf/internal/hyperv/kvp"
	"pouf/internal/hyperv/netvsp"
	"pouf/internal/hyperv/vmbus"
)

type partitionNetwork struct {
	ops    C.PoufPartitionNetOps
	lease  unsafe.Pointer
	closed bool
}

func (n *partitionNetwork) maxFrame() int {
	if n.ops.abi_version == C.POUF_PARTITION_NET_ABI_VERSION_1 {
		return C.POUF_PARTITION_MAX_FRAME_V1
	}
	return C.POUF_PARTITION_MAX_FRAME
}

func (n *partitionNetwork) TrySend(frame []byte) (bool, error) {
	if n.closed {
		return false, errors.New("network lease closed")
	}
	if len(frame) < 14 || len(frame) > n.maxFrame() {
		return false, netvsp.ErrMessage
	}
	rc := C.pouf_partition_net_send(&n.ops, n.lease, (*C.uint8_t)(unsafe.Pointer(&frame[0])), C.size_t(len(frame)))
	if rc == C.POUF_IO_AGAIN {
		return false, nil
	}
	return rc == 0, partitionCallbackError("network send", rc)
}
func (n *partitionNetwork) Receive() ([]byte, bool, error) {
	if n.closed {
		return nil, false, errors.New("network lease closed")
	}
	frame := make([]byte, n.maxFrame())
	var size C.size_t
	rc := C.pouf_partition_net_receive(&n.ops, n.lease, (*C.uint8_t)(unsafe.Pointer(&frame[0])), C.size_t(len(frame)), &size)
	if rc == C.POUF_IO_AGAIN {
		return nil, false, nil
	}
	if err := partitionCallbackError("network receive", rc); err != nil {
		return nil, false, err
	}
	if size < 14 || size > C.size_t(len(frame)) {
		return nil, false, fmt.Errorf("invalid received frame size %d", uint64(size))
	}
	return frame[:int(size)], true, nil
}
func (n *partitionNetwork) Close() error {
	if n.closed {
		return nil
	}
	if err := partitionCallbackError("network close", C.pouf_partition_net_close(&n.ops, n.lease)); err != nil {
		return err
	}
	n.closed = true
	return nil
}

func partitionNetDevice(ops *C.PoufPartitionNetOps, opaque unsafe.Pointer, instance *C.uint8_t, mac *C.uint8_t) (vmbus.AdapterDevice, error) {
	if ops == nil || C.pouf_partition_net_ops_valid(ops) == 0 || instance == nil || mac == nil {
		return nil, errors.New("invalid partition network ABI, instance or MAC")
	}
	var id vmbus.GUID
	var address [6]byte
	copy(id[:], unsafe.Slice((*byte)(unsafe.Pointer(instance)), len(id)))
	copy(address[:], unsafe.Slice((*byte)(unsafe.Pointer(mac)), len(address)))
	copied := *ops
	factory := func() (netvsp.FrameBackend, error) {
		var lease unsafe.Pointer
		rc := C.pouf_partition_net_open(&copied, opaque, &lease)
		if lease == nil {
			if rc != 0 {
				return nil, fmt.Errorf("network open: %d", int(rc))
			}
			return nil, errors.New("network open returned a null lease")
		}
		backend := &partitionNetwork{ops: copied, lease: lease}
		if rc != 0 {
			return backend, fmt.Errorf("network open returned a lease with failure: %d", int(rc))
		}
		return backend, nil
	}
	return netvsp.NewDevice(id, address, factory)
}

//export PoufPartitionCreateWithDevices
func PoufPartitionCreateWithDevices(ops *C.PoufPartitionOps, opaque unsafe.Pointer, vpCount C.uint32_t, heartbeatID *C.uint8_t, config *C.PoufPartitionDevices, errbuf *C.char, errcap C.size_t) C.uint64_t {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	diagnostic(errbuf, errcap, nil)
	devices, err := partitionDeviceList(config)
	if err != nil {
		diagnostic(errbuf, errcap, err)
		return 0
	}
	return createPartition(ops, opaque, vpCount, heartbeatID, devices, nil, nil, errbuf, errcap)
}

func partitionDeviceList(config *C.PoufPartitionDevices) ([]vmbus.AdapterDevice, error) {
	if config == nil || C.pouf_partition_devices_valid(config) == 0 {
		return nil, errors.New("invalid partition devices ABI")
	}
	var devices []vmbus.AdapterDevice
	if config.disk_ops != nil {
		dev, err := partitionDiskDevice(config.disk_ops, config.disk_opaque, &config.disk_id[0], (*C.char)(unsafe.Pointer(config.disk_serial)), config.disk_serial_size)
		if err != nil {
			return nil, err
		}
		devices = append(devices, dev)
	}
	if config.abi_version >= C.POUF_PARTITION_DEVICES_ABI_VERSION && config.resource_ops != nil {
		dev, err := partitionDiskDevice(config.resource_ops, config.resource_opaque, &config.resource_id[0], (*C.char)(unsafe.Pointer(config.resource_serial)), config.resource_serial_size)
		if err != nil {
			return nil, err
		}
		devices = append(devices, dev)
	}
	if config.abi_version >= C.POUF_PARTITION_DEVICES_ABI_VERSION_2 && config.optical_ops != nil {
		dev, err := partitionStorageDevice(config.optical_ops, config.optical_opaque, &config.optical_id[0], (*C.char)(unsafe.Pointer(config.optical_serial)), config.optical_serial_size, true)
		if err != nil {
			return nil, err
		}
		devices = append(devices, dev)
	}
	if config.net_ops != nil {
		dev, err := partitionNetDevice(config.net_ops, config.net_opaque, &config.net_id[0], &config.mac[0])
		if err != nil {
			return nil, err
		}
		devices = append(devices, dev)
	}
	if config.abi_version >= C.POUF_PARTITION_DEVICES_ABI_VERSION_3 && config.enable_kvp != 0 {
		devices = append(devices, kvp.NewDevice())
	}
	return devices, nil
}
