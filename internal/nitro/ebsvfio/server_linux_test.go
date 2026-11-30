// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package ebsvfio

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
	"pouf/internal/nitro/nvme"
	"pouf/internal/vfiouser"
)

func TestPendingBitsInMSIXBAR(t *testing.T) {
	relay, err := vfiouser.NewIRQRelay(2, vectorCount)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	if err := relay.Signal(0); err != nil {
		t.Fatal(err)
	}
	if err := relay.Signal(8); err != nil {
		t.Fatal(err)
	}
	d := device{irq: relay}
	info := make([]byte, 16)
	binary.LittleEndian.PutUint32(info, 16)
	binary.LittleEndian.PutUint32(info[8:], 2)
	capability, code, fatal := d.handle(context.Background(), vfiouser.Message{Command: 7, Data: info})
	if code != 0 || fatal != nil || binary.LittleEndian.Uint32(capability[4:]) != 3 || binary.LittleEndian.Uint32(capability[12:]) != vectorCount {
		t.Fatalf("IRQ capabilities: %x errno=%d err=%v", capability, code, fatal)
	}
	out, code, fatal := d.handle(context.Background(), request(9, 2, 0x7ff, 4, nil))
	if code != 0 || fatal != nil || !bytes.Equal(out[16:], []byte{0, 1, 1, 0}) {
		t.Fatalf("PBA read: %x errno=%d err=%v", out, code, fatal)
	}
}

type testMemory []byte

func (m testMemory) ReadGuest(a uint64, b []byte) error {
	if a > uint64(len(m)) || uint64(len(b)) > uint64(len(m))-a {
		return unix.EFAULT
	}
	copy(b, m[a:])
	return nil
}

func TestControllerResetDiscardsUnassignedCompletionInterrupt(t *testing.T) {
	for _, reset := range []string{"controller-disable", "transport", "unchanged-controller"} {
		t.Run(reset, func(t *testing.T) {
			disk, err := os.Create(filepath.Join(t.TempDir(), "disk.raw"))
			if err != nil {
				t.Fatal(err)
			}
			defer disk.Close()
			irq, err := vfiouser.NewIRQRelay(2, vectorCount)
			if err != nil {
				t.Fatal(err)
			}
			defer irq.Close()
			mem := make(testMemory, 0x8000)
			id := nvme.Identity{VolumeID: "vol-0123456789abcdef0", DeviceName: "sda1", CapacityBytes: 4096, BlockSize: 512}
			regs, err := nvme.NewRegistersWithBackendVectors(mem, id, disk, vectorCount, irq.Signal)
			if err != nil {
				t.Fatal(err)
			}
			d := device{regs: regs, irq: irq}
			call := func(m vfiouser.Message) {
				t.Helper()
				_, code, fatal := d.handle(context.Background(), m)
				if code != 0 || fatal != nil {
					t.Fatalf("command %d: errno=%d error=%v", m.Command, code, fatal)
				}
			}
			write := func(offset uint64, value uint32) {
				t.Helper()
				var data [4]byte
				binary.LittleEndian.PutUint32(data[:], value)
				call(request(10, 0, offset, 4, data[:]))
			}
			boot := func() {
				t.Helper()
				write(nvme.RegAQA, 1<<16|1)
				write(nvme.RegASQ, 0x1000)
				write(nvme.RegACQ, 0x2000)
				write(nvme.RegCC, 4<<20|6<<16|1)
				clear(mem[0x1000:0x1040])
				mem[0x1000] = 6 // Identify Controller.
				binary.LittleEndian.PutUint64(mem[0x1018:], 0x3000)
				binary.LittleEndian.PutUint32(mem[0x1028:], 1)
				write(nvme.RegAdminSQTail, 1)
			}
			boot() // Completion and IRQ occur before QEMU assigns an eventfd.
			if err := irq.Signal(8); err != nil {
				t.Fatal(err)
			}
			if binary.LittleEndian.Uint16(mem[0x200e:]) != 1 {
				t.Fatal("identify did not complete")
			}
			if reset == "controller-disable" {
				write(nvme.RegCC, 0)
			} else if reset == "transport" {
				call(vfiouser.Message{Command: 13})
			} else {
				write(nvme.RegCC, 4<<20|6<<16|1)
			}
			fd, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fd)
			fd8, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fd8)
			payload := make([]byte, 20)
			for i, v := range []uint32{20, 0x24, 2, 0, 1} {
				binary.LittleEndian.PutUint32(payload[i*4:], v)
			}
			call(vfiouser.Message{Command: 8, Data: payload, FDs: []int{fd}})
			binary.LittleEndian.PutUint32(payload[12:], 8)
			call(vfiouser.Message{Command: 8, Data: payload, FDs: []int{fd8}})
			var event [8]byte
			if reset == "unchanged-controller" {
				if n, err := unix.Read(fd, event[:]); err != nil || n != 8 || binary.NativeEndian.Uint64(event[:]) != 1 {
					t.Fatalf("unchanged controller lost pending interrupt: n=%d event=%x err=%v", n, event, err)
				}
				if n, err := unix.Read(fd8, event[:]); err != nil || n != 8 || binary.NativeEndian.Uint64(event[:]) != 1 {
					t.Fatalf("unchanged controller lost vector 8: n=%d event=%x err=%v", n, event, err)
				}
				return
			}
			if _, err := unix.Read(fd, event[:]); !errors.Is(err, unix.EAGAIN) {
				t.Fatalf("stale interrupt after reset: %v", err)
			}
			if _, err := unix.Read(fd8, event[:]); !errors.Is(err, unix.EAGAIN) {
				t.Fatalf("stale vector 8 after reset: %v", err)
			}
			boot()
			if n, err := unix.Read(fd, event[:]); err != nil || n != 8 || binary.NativeEndian.Uint64(event[:]) != 1 {
				t.Fatalf("new completion interrupt: n=%d event=%x err=%v", n, event, err)
			}
		})
	}
}

func TestIOQueuesSignalTheirAssignedVectors(t *testing.T) {
	disk, err := os.Create(filepath.Join(t.TempDir(), "disk.raw"))
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	if err := disk.Truncate(1 << 20); err != nil {
		t.Fatal(err)
	}
	irq, err := vfiouser.NewIRQRelay(2, vectorCount)
	if err != nil {
		t.Fatal(err)
	}
	defer irq.Close()
	mem := make(testMemory, 0x10000)
	id := nvme.Identity{VolumeID: "vol-0123456789abcdef0", DeviceName: "sda1", CapacityBytes: 1 << 20, BlockSize: 512}
	regs, err := nvme.NewRegistersWithBackendVectors(mem, id, disk, vectorCount, irq.Signal)
	if err != nil {
		t.Fatal(err)
	}
	d := device{regs: regs, irq: irq}
	call := func(msg vfiouser.Message) {
		t.Helper()
		_, code, fatal := d.handle(context.Background(), msg)
		if code != 0 || fatal != nil {
			t.Fatalf("command %d: errno=%d error=%v", msg.Command, code, fatal)
		}
	}
	fds := make([]int, 2)
	for i := range fds {
		fds[i], err = unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fds[i])
	}
	irqSet := make([]byte, 20)
	for i, v := range []uint32{20, 0x24, 2, 1, 2} {
		binary.LittleEndian.PutUint32(irqSet[i*4:], v)
	}
	call(vfiouser.Message{Command: 8, Data: irqSet, FDs: fds})
	write := func(offset uint64, value uint32) {
		t.Helper()
		var data [4]byte
		binary.LittleEndian.PutUint32(data[:], value)
		call(request(10, 0, offset, 4, data[:]))
	}
	write(nvme.RegAQA, 7<<16|7)
	write(nvme.RegASQ, 0x1000)
	write(nvme.RegACQ, 0x2000)
	write(nvme.RegCC, 4<<20|6<<16|1)
	for i, item := range []struct {
		op    byte
		id    uint32
		base  uint64
		flags uint32
	}{{5, 1, 0x4000, 1<<16 | 3}, {1, 1, 0x3000, 1<<16 | 1}, {5, 2, 0x6000, 2<<16 | 3}, {1, 2, 0x5000, 2<<16 | 1}} {
		cmd := mem[0x1000+i*64 : 0x1040+i*64]
		cmd[0] = item.op
		binary.LittleEndian.PutUint64(cmd[24:], item.base)
		binary.LittleEndian.PutUint32(cmd[40:], 3<<16|item.id)
		binary.LittleEndian.PutUint32(cmd[44:], item.flags)
		write(nvme.RegAdminSQTail, uint32(i+1))
		if status := binary.LittleEndian.Uint16(mem[0x200e+i*16:]); status != 1 {
			t.Fatalf("admin command %d status=%#x", i, status)
		}
		write(nvme.RegAdminCQHead, uint32(i+1))
	}
	for i, sq := range []int{0x3000, 0x5000} {
		cmd := mem[sq : sq+64]
		cmd[0] = 1 // write
		binary.LittleEndian.PutUint32(cmd[4:], 1)
		binary.LittleEndian.PutUint64(cmd[24:], uint64(0x7000+i*0x1000))
		binary.LittleEndian.PutUint64(cmd[40:], uint64(i+1))
		write(uint64(nvme.RegAdminSQTail)+uint64(i+1)*8, 1)
		var event [8]byte
		if n, err := unix.Read(fds[i], event[:]); err != nil || n != 8 || binary.NativeEndian.Uint64(event[:]) != 1 {
			t.Fatalf("queue %d interrupt: n=%d value=%x err=%v", i+1, n, event, err)
		}
		if _, err := unix.Read(fds[1-i], event[:]); !errors.Is(err, unix.EAGAIN) {
			t.Fatalf("queue %d signalled wrong vector: %v", i+1, err)
		}
	}
}
func (m testMemory) WriteGuest(a uint64, b []byte) error {
	if a > uint64(len(m)) || uint64(len(b)) > uint64(len(m))-a {
		return unix.EFAULT
	}
	copy(m[a:], b)
	return nil
}
func request(cmd uint16, index uint32, offset uint64, count uint32, data []byte) vfiouser.Message {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint64(b, offset)
	binary.LittleEndian.PutUint32(b[8:], index)
	binary.LittleEndian.PutUint32(b[12:], count)
	return vfiouser.Message{Command: cmd, Data: append(b, data...)}
}
func TestDeviceRegisterValidationAndReset(t *testing.T) {
	disk, err := os.Create(filepath.Join(t.TempDir(), "disk.raw"))
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	id := nvme.Identity{VolumeID: "vol-0123456789abcdef0", DeviceName: "sda1", CapacityBytes: 4096, BlockSize: 512}
	regs, err := nvme.NewRegistersWithBackend(make(testMemory, 0x8000), id, disk, nil)
	if err != nil {
		t.Fatal(err)
	}
	irq, err := vfiouser.NewIRQRelay(2, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer irq.Close()
	d := device{regs: regs, irq: irq}
	ctx := context.Background()
	reply, code, fatal := d.handle(ctx, request(9, 0, 0, 8, nil))
	if code != 0 || fatal != nil || len(reply) != 24 || binary.LittleEndian.Uint64(reply[16:])&0xffff != 4095 {
		t.Fatalf("CAP: %x %d %v", reply, code, fatal)
	}
	for _, msg := range []vfiouser.Message{request(9, 0, 1, 4, nil), request(9, 0, 0, 2, nil), request(10, 0, 0, 4, nil), request(9, 2, 4095, 4, nil), request(9, 7, 255, 4, nil)} {
		_, code, fatal := d.handle(ctx, msg)
		if code != uint32(unix.EINVAL) || fatal != nil {
			t.Fatalf("invalid request: %d %v", code, fatal)
		}
	}
	payload := make([]byte, 4)
	binary.LittleEndian.PutUint32(payload, 0x10001)
	if _, code, fatal := d.handle(ctx, request(10, 0, nvme.RegAQA, 4, payload)); code != 0 || fatal != nil {
		t.Fatalf("AQA: %d %v", code, fatal)
	}
	if _, code, fatal := d.handle(ctx, vfiouser.Message{Command: 13}); code != 0 || fatal != nil {
		t.Fatalf("reset: %d %v", code, fatal)
	}
	reply, code, fatal = d.handle(ctx, request(9, 0, nvme.RegAQA, 4, nil))
	if code != 0 || fatal != nil || binary.LittleEndian.Uint32(reply[16:]) != 0 {
		t.Fatalf("reset AQA: %x %d %v", reply, code, fatal)
	}
}
