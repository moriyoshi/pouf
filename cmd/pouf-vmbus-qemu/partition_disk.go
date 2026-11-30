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

	"pouf/internal/hyperv/storvsp"
	"pouf/internal/hyperv/vmbus"
)

type partitionDisk struct {
	ops      C.PoufPartitionDiskOps
	lease    unsafe.Pointer
	capacity int64
	readonly bool
	closed   bool
}

func (d *partitionDisk) Capacity() int64 { return d.capacity }
func (d *partitionDisk) ReadOnly() bool  { return d.readonly }
func (d *partitionDisk) ReadAt(p []byte, off int64) (int, error) {
	if d.closed {
		return 0, errors.New("disk lease closed")
	}
	rc := C.pouf_partition_disk_read(&d.ops, d.lease, C.int64_t(off), (*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(p))), C.size_t(len(p)))
	if rc != 0 {
		return 0, fmt.Errorf("disk read: %d", int(rc))
	}
	return len(p), nil
}
func (d *partitionDisk) WriteAt(p []byte, off int64) (int, error) {
	if d.closed {
		return 0, errors.New("disk lease closed")
	}
	if d.readonly {
		return 0, errors.New("disk is read-only")
	}
	rc := C.pouf_partition_disk_write(&d.ops, d.lease, C.int64_t(off), (*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(p))), C.size_t(len(p)))
	if rc != 0 {
		return 0, fmt.Errorf("disk write: %d", int(rc))
	}
	return len(p), nil
}
func (d *partitionDisk) Sync() error {
	if d.closed {
		return errors.New("disk lease closed")
	}
	return partitionCallbackError("disk flush", C.pouf_partition_disk_flush(&d.ops, d.lease))
}
func (d *partitionDisk) DiscardSupported() bool {
	return !d.closed && !d.readonly && C.pouf_partition_disk_discard_supported(&d.ops, d.lease) == 1
}
func (d *partitionDisk) Discard(offset, length int64) error {
	if !d.DiscardSupported() || offset < 0 || length <= 0 || offset%storvsp.BlockSize != 0 || length%storvsp.BlockSize != 0 || offset > d.capacity || length > d.capacity-offset {
		return errors.New("invalid or unsupported disk discard")
	}
	return partitionCallbackError("disk discard", C.pouf_partition_disk_discard(&d.ops, d.lease, C.int64_t(offset), C.int64_t(length)))
}
func (d *partitionDisk) Close() error {
	if d.closed {
		return nil
	}
	if err := partitionCallbackError("disk close", C.pouf_partition_disk_close(&d.ops, d.lease)); err != nil {
		return err
	}
	d.closed = true
	return nil
}

//export PoufPartitionCreateWithDisk
func PoufPartitionCreateWithDisk(ops *C.PoufPartitionOps, opaque unsafe.Pointer, vpCount C.uint32_t, heartbeatID *C.uint8_t, diskOps *C.PoufPartitionDiskOps, diskOpaque unsafe.Pointer, diskID *C.uint8_t, serial *C.char, serialSize C.size_t, errbuf *C.char, errcap C.size_t) C.uint64_t {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	diagnostic(errbuf, errcap, nil)
	dev, err := partitionDiskDevice(diskOps, diskOpaque, diskID, serial, serialSize)
	if err != nil {
		diagnostic(errbuf, errcap, err)
		return 0
	}
	return createPartition(ops, opaque, vpCount, heartbeatID, []vmbus.AdapterDevice{dev}, nil, nil, errbuf, errcap)
}

func partitionDiskDevice(diskOps *C.PoufPartitionDiskOps, diskOpaque unsafe.Pointer, diskID *C.uint8_t, serial *C.char, serialSize C.size_t) (vmbus.AdapterDevice, error) {
	return partitionStorageDevice(diskOps, diskOpaque, diskID, serial, serialSize, false)
}

func partitionStorageDevice(diskOps *C.PoufPartitionDiskOps, diskOpaque unsafe.Pointer, diskID *C.uint8_t, serial *C.char, serialSize C.size_t, optical bool) (vmbus.AdapterDevice, error) {
	if diskOps == nil || C.pouf_partition_disk_ops_valid(diskOps) == 0 || diskID == nil || serial == nil || serialSize == 0 || serialSize > 32 {
		return nil, errors.New("invalid partition disk ABI, instance or serial")
	}
	var id vmbus.GUID
	copy(id[:], unsafe.Slice((*byte)(unsafe.Pointer(diskID)), len(id)))
	var copied C.PoufPartitionDiskOps
	if C.pouf_partition_disk_ops_copy(&copied, diskOps) != 0 {
		return nil, errors.New("invalid partition disk ABI")
	}
	factory := func() (storvsp.Backend, error) {
		var lease unsafe.Pointer
		var capacity C.int64_t
		var readonly C.uint32_t
		rc := C.pouf_partition_disk_open(&copied, diskOpaque, &lease, &capacity, &readonly)
		if lease == nil {
			if rc != 0 {
				return nil, fmt.Errorf("disk open: %d", int(rc))
			}
			return nil, errors.New("disk open returned a null lease")
		}
		disk := &partitionDisk{ops: copied, lease: lease, capacity: int64(capacity), readonly: readonly != 0}
		if rc != 0 {
			return disk, fmt.Errorf("disk open returned a lease with failure: %d", int(rc))
		}
		if readonly > 1 {
			return disk, errors.New("invalid disk read-only flag")
		}
		return disk, nil
	}
	name := string(unsafe.Slice((*byte)(unsafe.Pointer(serial)), int(serialSize)))
	if optical {
		return storvsp.NewOpticalDevice(id, name, factory)
	}
	dev, err := storvsp.NewDevice(id, name, factory)
	if err != nil {
		return nil, err
	}
	return dev, nil
}
