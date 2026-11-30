// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package gvnicvfio

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"pouf/internal/gce/gvnic"
	"pouf/internal/vfiouser"
)

type ram []byte

func (m ram) ReadGuest(addr uint64, data []byte) error {
	if addr > uint64(len(m)) || uint64(len(data)) > uint64(len(m))-addr {
		return unix.EFAULT
	}
	copy(data, m[addr:])
	return nil
}
func (m ram) WriteGuest(addr uint64, data []byte) error {
	if addr > uint64(len(m)) || uint64(len(data)) > uint64(len(m))-addr {
		return unix.EFAULT
	}
	copy(m[addr:], data)
	return nil
}
func request(cmd uint16, region uint32, offset uint64, size uint32, data ...byte) vfiouser.Message {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint64(b, offset)
	binary.LittleEndian.PutUint32(b[8:], region)
	binary.LittleEndian.PutUint32(b[12:], size)
	return vfiouser.Message{Command: cmd, Data: append(b, data...)}
}

func TestPendingBitsInMSIXBAR(t *testing.T) {
	relay, err := vfiouser.NewIRQRelay(2, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	if err := relay.Signal(2); err != nil {
		t.Fatal(err)
	}
	var config [256]byte
	var bar [4096]byte
	info := make([]byte, 16)
	binary.LittleEndian.PutUint32(info, 16)
	binary.LittleEndian.PutUint32(info[8:], 2)
	capability, code, fatal := controlRequest(context.Background(), vfiouser.Message{Command: 7, Data: info}, nil, nil, &config, relay, &bar, 3)
	if code != 0 || fatal != nil || binary.LittleEndian.Uint32(capability[4:]) != 3 {
		t.Fatalf("IRQ capabilities: %x errno=%d err=%v", capability, code, fatal)
	}
	out, code, fatal := controlRequest(context.Background(), request(9, 1, 0x7ff, 4), nil, nil, &config, relay, &bar, 3)
	if code != 0 || fatal != nil || !bytes.Equal(out[16:], []byte{0, 4, 0, 0}) {
		t.Fatalf("PBA read: %x errno=%d err=%v", out, code, fatal)
	}
}

func TestExplicitMaskThroughControlRequest(t *testing.T) {
	relay, err := vfiouser.NewIRQRelay(2, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	fd, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	var config [256]byte
	var bar [4096]byte
	call := func(m vfiouser.Message) []byte {
		t.Helper()
		out, code, fatal := controlRequest(context.Background(), m, nil, nil, &config, relay, &bar, 3)
		if code != 0 || fatal != nil {
			t.Fatalf("control errno=%d err=%v", code, fatal)
		}
		return out
	}
	irq := func(flags uint32, fds ...int) vfiouser.Message {
		b := make([]byte, 20)
		for i, value := range []uint32{20, flags, 2, 1, 1} {
			binary.LittleEndian.PutUint32(b[4*i:], value)
		}
		return vfiouser.Message{Command: 8, Data: b, FDs: fds}
	}
	call(irq(0x24, fd))
	call(irq(0x09))
	if err := relay.Signal(1); err != nil {
		t.Fatal(err)
	}
	if out := call(request(9, 1, 0x800, 1)); out[16] != 2 {
		t.Fatalf("masked pending bits: %x", out)
	}
	var event [8]byte
	if _, err := unix.Read(fd, event[:]); !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("masked interrupt delivered: %v", err)
	}
	call(irq(0x11))
	if n, err := unix.Read(fd, event[:]); err != nil || n != 8 || binary.NativeEndian.Uint64(event[:]) != 1 {
		t.Fatalf("unmask delivery: %d %x %v", n, event, err)
	}
	if out := call(request(9, 1, 0x800, 1)); out[16] != 0 {
		t.Fatalf("unmasked pending bits: %x", out)
	}
}
func TestControlDiscoveryAndReset(t *testing.T) {
	mem := make(ram, 0x5000)
	mac := [6]byte{2, 0, 0, 0, 0, 1}
	regs, err := NewRegisterRegion(mem, mac)
	if err != nil {
		t.Fatal(err)
	}
	var cfg [256]byte
	call := func(m vfiouser.Message) []byte {
		t.Helper()
		out, errno, fatal := controlRequest(context.Background(), m, nil, regs, &cfg, nil, nil, 0)
		if errno != 0 || fatal != nil {
			t.Fatalf("command %d errno=%d fatal=%v", m.Command, errno, fatal)
		}
		return out
	}
	if got := call(request(9, 0, gvnic.RegDeviceStatus, 4)); !bytes.Equal(got[16:], []byte{0, 0, 0, 20}) {
		t.Fatalf("big-endian status: %x", got)
	}
	call(request(10, 0, gvnic.RegDriverVersion, 1, 2))
	if got := call(request(9, 0, gvnic.RegDriverVersion, 1)); got[16] != 2 {
		t.Fatalf("version: %x", got)
	}
	call(request(10, 0, gvnic.RegAdminLength, 2, 0x10, 0))
	call(request(10, 0, gvnic.RegAdminBaseLow, 4, 0, 0, 0x10, 0))
	call(request(10, 0, gvnic.RegDriverStatus, 4, 0, 0, 0, 1))
	binary.BigEndian.PutUint32(mem[0x1000:], 1)
	binary.BigEndian.PutUint64(mem[0x1008:], 0x3000)
	binary.BigEndian.PutUint32(mem[0x1010:], 1)
	binary.BigEndian.PutUint32(mem[0x1014:], 40)
	call(request(10, 0, gvnic.RegAdminDoorbell, 4, 0, 0, 0, 1))
	if binary.BigEndian.Uint32(mem[0x1004:]) != gvnic.StatusPassed || !bytes.Equal(mem[0x3018:0x301e], mac[:]) {
		t.Fatal("admin discovery was not completed by DMA")
	}
	if got := call(request(9, 0, gvnic.RegAdminEventCounter, 4)); binary.BigEndian.Uint32(got[16:]) != 1 {
		t.Fatalf("counter: %x", got)
	}
	call(vfiouser.Message{Command: 13})
	if got := call(request(9, 0, gvnic.RegAdminEventCounter, 4)); binary.BigEndian.Uint32(got[16:]) != 0 {
		t.Fatalf("reset: %x", got)
	}
	for _, bad := range []vfiouser.Message{request(9, 0, 1, 4), request(9, 0, 0, 3), request(10, 0, 0, 4, 1), request(9, 1, 0, 4)} {
		_, errno, fatal := controlRequest(context.Background(), bad, nil, regs, &cfg, nil, nil, 0)
		if errno != uint32(unix.EINVAL) || fatal != nil {
			t.Fatalf("bad access: errno=%d fatal=%v", errno, fatal)
		}
	}
}
func TestDMAFailureTerminatesControl(t *testing.T) {
	regs, _ := NewRegisterRegion(make(ram, 0x1000), [6]byte{2})
	var cfg [256]byte
	_, errno, fatal := controlRequest(context.Background(), request(10, 0, gvnic.RegAdminPFN, 4, 0, 0, 0, 2), nil, regs, &cfg, nil, nil, 0)
	if errno != 0 || fatal != nil {
		t.Fatalf("setup: %d %v", errno, fatal)
	}
	_, errno, fatal = controlRequest(context.Background(), request(10, 0, gvnic.RegAdminDoorbell, 4, 0, 0, 0, 1), nil, regs, &cfg, nil, nil, 0)
	if errno != 0 || !errors.Is(fatal, unix.EFAULT) {
		t.Fatalf("DMA failure: %d %v", errno, fatal)
	}
}

func TestPCIConfigurationAndHandshakeCancellation(t *testing.T) {
	regs, _ := NewRegisterRegion(make(ram, 0x5000), [6]byte{2})
	var cfg [256]byte
	binary.LittleEndian.PutUint16(cfg[:], vendorID)
	binary.LittleEndian.PutUint16(cfg[2:], deviceID)
	call := func(m vfiouser.Message) []byte {
		t.Helper()
		body, errno, fatal := controlRequest(context.Background(), m, nil, regs, &cfg, nil, nil, 0)
		if errno != 0 || fatal != nil {
			t.Fatalf("errno=%d fatal=%v", errno, fatal)
		}
		return body
	}
	call(request(10, 7, 0, 4, 0xff, 0xff, 0xff, 0xff))
	if binary.LittleEndian.Uint16(cfg[:]) != vendorID || binary.LittleEndian.Uint16(cfg[2:]) != deviceID {
		t.Fatal("PCI identity was writable")
	}
	info := make([]byte, 32)
	binary.LittleEndian.PutUint32(info, 32)
	if body := call(vfiouser.Message{Command: 5, Data: info}); binary.LittleEndian.Uint64(body[16:]) != barSize {
		t.Fatalf("BAR0: %x", body)
	}
	binary.LittleEndian.PutUint32(info[8:], 2)
	if body := call(vfiouser.Message{Command: 5, Data: info}); binary.LittleEndian.Uint64(body[16:]) != 0 {
		t.Fatalf("control endpoint advertised packet BAR: %x", body)
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	left, right := os.NewFile(uintptr(fds[0]), "server"), os.NewFile(uintptr(fds[1]), "client")
	defer right.Close()
	conn, err := net.FileConn(left)
	_ = left.Close()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := vfiouser.NewPeer(conn.(*net.UnixConn))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ServeControl(ctx, peer, [6]byte{2}) }()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handshake did not stop on cancellation")
	}
}
