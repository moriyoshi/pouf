// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package enavfio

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
	"pouf/internal/nitro/ena"
	"pouf/internal/vfiouser"
)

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
	out, code, fatal := controlRequest(context.Background(), regionMessage(9, 1, 0x7ff, 4), nil, nil, &config, relay, &bar, 3)
	if code != 0 || fatal != nil || !bytes.Equal(out[16:], []byte{0, 4, 0, 0}) {
		t.Fatalf("PBA read: %x errno=%d err=%v", out, code, fatal)
	}
}

func TestControlRequests(t *testing.T) {
	regs, err := NewRegisterRegion(0, testMemory{}, [6]byte{2, 0, 0, 0, 0, 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var config [256]byte
	binary.LittleEndian.PutUint16(config[:], vendorID)
	binary.LittleEndian.PutUint16(config[2:], deviceID)
	call := func(m vfiouser.Message) ([]byte, uint32) {
		t.Helper()
		body, errno, fatal := controlRequest(context.Background(), m, nil, regs, &config, nil, nil, 0)
		if fatal != nil {
			t.Fatal(fatal)
		}
		return body, errno
	}
	info := make([]byte, 16)
	binary.LittleEndian.PutUint32(info, 16)
	body, errno := call(vfiouser.Message{Command: 4, Data: info})
	if errno != 0 || len(body) != 16 || binary.LittleEndian.Uint32(body[8:]) != 9 {
		t.Fatalf("device info: %x errno=%d", body, errno)
	}
	region := make([]byte, 32)
	binary.LittleEndian.PutUint32(region, 32)
	body, errno = call(vfiouser.Message{Command: 5, Data: region})
	if errno != 0 || binary.LittleEndian.Uint64(body[16:]) != registerBARSize {
		t.Fatalf("BAR: %x errno=%d", body, errno)
	}
	binary.LittleEndian.PutUint32(region[8:], 9)
	if _, errno := call(vfiouser.Message{Command: 5, Data: region}); errno != uint32(unix.EINVAL) {
		t.Fatalf("invalid region errno: %d", errno)
	}
	// Attempts to overwrite identification are ignored; command and BAR0
	// can be written by PCI enumeration without changing unrelated bytes.
	_, errno = call(regionMessage(10, 7, 0, 4, 0xff, 0xff, 0xff, 0xff))
	if errno != 0 || binary.LittleEndian.Uint16(config[:]) != vendorID || binary.LittleEndian.Uint16(config[2:]) != deviceID {
		t.Fatalf("identity modified: %x errno=%d", config[:4], errno)
	}
	_, errno = call(regionMessage(10, 7, 4, 4, 0xff, 0xff, 0xff, 0xff))
	if errno != 0 || config[4] != 7 || config[5] != 0 || config[6] != 0 {
		t.Fatalf("command write: %x errno=%d", config[4:8], errno)
	}
	body, errno = call(regionMessage(9, 7, 0, 4))
	if errno != 0 || len(body) != 20 || binary.LittleEndian.Uint16(body[16:]) != vendorID {
		t.Fatalf("config read: %x errno=%d", body, errno)
	}
	if _, errno := call(regionMessage(9, 7, 255, 4)); errno != uint32(unix.EINVAL) {
		t.Fatalf("out of range errno=%d", errno)
	}
	if _, errno := call(regionMessage(10, 0, ena.RegSQBaseLow, 4, 0, 0x50, 0x34, 0x12)); errno != 0 {
		t.Fatalf("register write: %d", errno)
	}
	if _, errno := call(vfiouser.Message{Command: 13}); errno != 0 {
		t.Fatalf("reset: %d", errno)
	}
	body, errno = call(regionMessage(9, 0, ena.RegSQBaseLow, 4))
	if errno != 0 || binary.LittleEndian.Uint32(body[16:]) != 0 {
		t.Fatalf("reset register: %x errno=%d", body, errno)
	}
	if _, errno := call(vfiouser.Message{Command: 15}); errno != uint32(unix.EOPNOTSUPP) {
		t.Fatalf("unknown command errno=%d", errno)
	}
}

func TestControlServerCancellationDuringHandshake(t *testing.T) {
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
	go func() { done <- ServeControl(ctx, peer, [6]byte{2, 0, 0, 0, 0, 1}) }()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not stop")
	}
}

type invalidDMAMemory struct{}

func (invalidDMAMemory) ReadGuest(uint64, []byte) error  { return unix.EINVAL }
func (invalidDMAMemory) WriteGuest(uint64, []byte) error { return unix.EINVAL }

func TestControlDMAFailureIsFatal(t *testing.T) {
	regs, err := NewRegisterRegion(0, invalidDMAMemory{}, [6]byte{2, 0, 0, 0, 0, 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var config [256]byte
	_, errno, fatal := controlRequest(context.Background(), regionMessage(10, 0, ena.RegReadResponseLow, 4, 0, 0x10, 0, 0), nil, regs, &config, nil, nil, 0)
	if errno != 0 || fatal != nil {
		t.Fatalf("set response address: errno=%d fatal=%v", errno, fatal)
	}
	_, errno, fatal = controlRequest(context.Background(), regionMessage(10, 0, ena.RegReadRequest, 4, 1, 0, 0, 0), nil, regs, &config, nil, nil, 0)
	if errno != 0 || !errors.Is(fatal, unix.EINVAL) {
		t.Fatalf("ambiguous DMA failure: errno=%d fatal=%v", errno, fatal)
	}
}
