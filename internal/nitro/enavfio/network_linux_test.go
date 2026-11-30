// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package enavfio

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"pouf/internal/nitro/ena"
	"pouf/internal/vfiouser"
)

func TestPacketBackendBoundedQueueAndOwnership(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	backend := newPacketBackend(context.Background(), left, nil, nil)
	defer backend.Close()
	packet := bytes.Repeat([]byte{0x5a}, 64)
	for i := 0; i < cap(backend.tx); i++ {
		if err := backend.SendPacket(packet); err != nil {
			t.Fatal(err)
		}
	}
	packet[0] = 0
	if got := (<-backend.tx)[0]; got != 0x5a {
		t.Fatalf("queued packet shares caller memory: %#x", got)
	}
	if err := backend.SendPacket(packet); err != nil {
		t.Fatal(err)
	}
	if err := backend.SendPacket(packet); !errors.Is(err, errNetworkBackpressure) {
		t.Fatalf("unbounded queue: %v", err)
	}
	if err := backend.SendPacket(packet[:13]); !errors.Is(err, unix.EINVAL) {
		t.Fatalf("short frame: %v", err)
	}
	backend.cancel()
	if err := backend.SendPacket(packet); !errors.Is(err, context.Canceled) {
		t.Fatalf("closed backend accepted packet: %v", err)
	}
}

func TestReceiveDropStatsRespectResetEpoch(t *testing.T) {
	mem := make(msixMemory, 0x4000)
	regs, err := NewRegisterRegion(0, mem, [6]byte{2}, testIRQ{})
	if err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	defer right.Close()
	backend := newPacketBackend(context.Background(), left, nil, nil)
	defer backend.Close()
	if err := regs.EnableIO(backend, 2); err != nil {
		t.Fatal(err)
	}
	write := func(offset, value uint32) {
		t.Helper()
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], value)
		if _, err := regs.Handle(regionMessage(10, 0, uint64(offset), 4, b[:]...)); err != nil {
			t.Fatalf("register %#x: %v", offset, err)
		}
	}
	write(ena.RegSQBaseLow, 0x1000)
	write(ena.RegCQBaseLow, 0x2000)
	write(ena.RegSQCaps, 64<<16|2)
	write(ena.RegCQCaps, 64<<16|2)
	// Start the admin queue and its queue manager with a basic-stats query.
	mem[0x1002], mem[0x1003] = 11, 1
	write(ena.RegAdminDoorbell, 1)
	if mem[0x2002] != 0 {
		t.Fatalf("initial stats query failed: %x", mem[0x2000:0x2040])
	}
	frame := make([]byte, 60)
	if _, ok, err := regs.ReceiveAuto(frame); ok || !errors.Is(err, ena.ErrNoReceiveBuffer) {
		t.Fatalf("retryable receive: accepted=%v err=%v", ok, err)
	}
	if _, ok, stale, err := regs.receiveAutoEpoch(frame, backend, 0); ok || stale || !errors.Is(err, ena.ErrNoReceiveBuffer) {
		t.Fatalf("discarded receive: accepted=%v stale=%v err=%v", ok, stale, err)
	}
	if _, ok, stale, err := regs.receiveAutoEpoch(frame, backend, 1); ok || !stale || err != nil {
		t.Fatalf("stale receive: accepted=%v stale=%v err=%v", ok, stale, err)
	}
	mem[0x1042], mem[0x1043] = 11, 1
	write(ena.RegAdminDoorbell, 2)
	if got := binary.LittleEndian.Uint64(mem[0x2040+8+4*8:]); got != 1 {
		t.Fatalf("guest-visible RX drops = %d, want 1", got)
	}
	regs.Reset()
	if _, ok, stale, err := regs.receiveAutoEpoch(frame, backend, 0); ok || !stale || err != nil {
		t.Fatalf("pre-reset frame survived reset: accepted=%v stale=%v err=%v", ok, stale, err)
	}
	clear(mem[0x1000:0x1080])
	clear(mem[0x2000:0x2080])
	write(ena.RegSQBaseLow, 0x1000)
	write(ena.RegCQBaseLow, 0x2000)
	write(ena.RegSQCaps, 64<<16|2)
	write(ena.RegCQCaps, 64<<16|2)
	mem[0x1002], mem[0x1003] = 11, 1
	write(ena.RegAdminDoorbell, 1)
	if got := binary.LittleEndian.Uint64(mem[0x2000+8+4*8:]); got != 0 || mem[0x2002] != 0 {
		t.Fatalf("reset retained RX drops or query failed: drops=%d status=%x", got, mem[0x2002])
	}
}

type resetObservedConn struct {
	net.Conn
	once    sync.Once
	writing chan struct{}
}

func (c *resetObservedConn) Write(p []byte) (int, error) {
	c.once.Do(func() { close(c.writing) })
	return c.Conn.Write(p)
}

func TestResetDropsQueuedFramesWhileWriteIsBlocked(t *testing.T) {
	for _, guestReset := range []bool{false, true} {
		name := "transport"
		if guestReset {
			name = "guest"
		}
		t.Run(name, func(t *testing.T) {
			left, right := net.Pipe()
			defer right.Close()
			conn := &resetObservedConn{Conn: left, writing: make(chan struct{})}
			irq, err := vfiouser.NewIRQRelay(2, 2)
			if err != nil {
				t.Fatal(err)
			}
			defer irq.Close()
			backend := newPacketBackend(context.Background(), conn, nil, irq)
			regs, err := NewRegisterRegion(0, testMemory{}, [6]byte{2}, irq)
			if err != nil {
				t.Fatal(err)
			}
			if err := regs.EnableIO(backend, 2); err != nil {
				t.Fatal(err)
			}
			backend.regs = regs
			backend.wg.Add(1)
			go func() { defer backend.wg.Done(); backend.writeLoop() }()
			defer backend.Close()
			first, stale, fresh := bytes.Repeat([]byte{1}, 60), bytes.Repeat([]byte{2}, 60), bytes.Repeat([]byte{3}, 60)
			if err := backend.SendPacket(first); err != nil {
				t.Fatal(err)
			}
			select {
			case <-conn.writing:
			case <-time.After(time.Second):
				t.Fatal("stream write did not start")
			}
			if err := backend.SendPacket(stale); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				if guestReset {
					_, err := regs.Handle(regionMessage(10, 0, ena.RegControl, 4, 1, 0, 0, 0))
					done <- err
				} else {
					regs.Reset()
					done <- nil
				}
			}()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("reset blocked on stream write")
			}
			if err := backend.SendPacket(fresh); err != nil {
				t.Fatal(err)
			}
			if err := right.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			for _, want := range [][]byte{first, fresh} {
				var header [4]byte
				if _, err := io.ReadFull(right, header[:]); err != nil {
					t.Fatal(err)
				}
				frame := make([]byte, binary.BigEndian.Uint32(header[:]))
				if _, err := io.ReadFull(right, frame); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(frame, want) {
					t.Fatalf("unexpected stream frame: %x", frame)
				}
			}
		})
	}
}

type partialReadConn struct {
	net.Conn
	reads          int
	firstRead      chan struct{}
	afterFirstByte chan struct{}
}

func (c *partialReadConn) Read(p []byte) (int, error) {
	c.reads++
	if c.reads == 1 && c.firstRead != nil {
		close(c.firstRead)
	}
	if c.reads == 2 && c.afterFirstByte != nil {
		close(c.afterFirstByte)
	}
	return c.Conn.Read(p)
}

func TestResetWhileReceiveReaderIsIdleAcceptsNextFrame(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	conn := &partialReadConn{Conn: left, firstRead: make(chan struct{})}
	backend := newPacketBackend(context.Background(), conn, nil, nil)
	defer backend.Close()
	regs, err := NewRegisterRegion(0, testMemory{}, [6]byte{2}, testIRQ{})
	if err != nil {
		t.Fatal(err)
	}
	if err := regs.EnableIO(backend, 2); err != nil {
		t.Fatal(err)
	}
	type result struct {
		frame []byte
		epoch uint64
		err   error
	}
	resultCh := make(chan result, 1)
	go func() { frame, epoch, err := backend.readFrame(); resultCh <- result{frame, epoch, err} }()
	select {
	case <-conn.firstRead:
	case <-time.After(time.Second):
		t.Fatal("reader did not become idle")
	}
	regs.Reset()
	packet := bytes.Repeat([]byte{0x5a}, 60)
	if _, err := right.Write(append([]byte{0, 0, 0, 60}, packet...)); err != nil {
		t.Fatal(err)
	}
	got := <-resultCh
	if got.err != nil || !bytes.Equal(got.frame, packet) {
		t.Fatalf("frame read: %v", got.err)
	}
	if _, _, stale, err := regs.receiveAutoEpoch(got.frame, backend, got.epoch); stale || !errors.Is(err, ena.ErrRegister) {
		t.Fatalf("new frame did not reach device: stale=%v err=%v", stale, err)
	}
}

func TestResetDropsFrameWhoseHeaderStartedBeforeReset(t *testing.T) {
	for _, guestReset := range []bool{false, true} {
		name := "transport"
		if guestReset {
			name = "guest"
		}
		t.Run(name, func(t *testing.T) {
			left, right := net.Pipe()
			defer right.Close()
			conn := &partialReadConn{Conn: left, afterFirstByte: make(chan struct{})}
			backend := newPacketBackend(context.Background(), conn, nil, nil)
			defer backend.Close()
			regs, err := NewRegisterRegion(0, testMemory{}, [6]byte{2}, testIRQ{})
			if err != nil {
				t.Fatal(err)
			}
			if err := regs.EnableIO(backend, 2); err != nil {
				t.Fatal(err)
			}
			type result struct {
				frame []byte
				epoch uint64
				err   error
			}
			resultCh := make(chan result, 1)
			go func() { frame, epoch, err := backend.readFrame(); resultCh <- result{frame, epoch, err} }()
			if _, err := right.Write([]byte{0}); err != nil {
				t.Fatal(err)
			}
			select {
			case <-conn.afterFirstByte:
			case <-time.After(time.Second):
				t.Fatal("reader did not observe the first header byte")
			}
			if guestReset {
				if _, err := regs.Handle(regionMessage(10, 0, ena.RegControl, 4, 1, 0, 0, 0)); err != nil {
					t.Fatal(err)
				}
			} else {
				regs.Reset()
			}
			packet := bytes.Repeat([]byte{0x5a}, 60)
			if _, err := right.Write(append([]byte{0, 0, 60}, packet...)); err != nil {
				t.Fatal(err)
			}
			got := <-resultCh
			if got.err != nil || !bytes.Equal(got.frame, packet) {
				t.Fatalf("frame read: %v", got.err)
			}
			if _, accepted, stale, err := regs.receiveAutoEpoch(got.frame, backend, got.epoch); accepted || !stale || err != nil {
				t.Fatalf("old frame: accepted=%v stale=%v err=%v", accepted, stale, err)
			}
			if _, _, stale, err := regs.receiveAutoEpoch(packet, backend, backend.rxEpoch.Load()); stale || !errors.Is(err, ena.ErrRegister) {
				t.Fatalf("current frame did not reach device: stale=%v err=%v", stale, err)
			}
		})
	}
}

type partialWriter struct{ bytes.Buffer }

func (w *partialWriter) Write(b []byte) (int, error) {
	if len(b) > 3 {
		b = b[:3]
	}
	return w.Buffer.Write(b)
}

type zeroWriter struct{}

func (zeroWriter) Write([]byte) (int, error) { return 0, nil }

func TestWriteNetworkBytesHandlesPartialWrites(t *testing.T) {
	var writer partialWriter
	want := []byte("ethernet frame")
	if err := writeNetworkBytes(&writer, want); err != nil || !bytes.Equal(writer.Bytes(), want) {
		t.Fatalf("write: %q %v", writer.Bytes(), err)
	}
	if err := writeNetworkBytes(zeroWriter{}, want); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("zero write: %v", err)
	}
}

// The wrapper pauses after the stream consumed a byte but before the caller
// can snapshot the reset epoch, reproducing the exact read/reset race.
type delayedFirstByteConn struct {
	net.Conn
	once              sync.Once
	consumed, proceed chan struct{}
}

func (c *delayedFirstByteConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if len(p) == 1 && n == 1 {
		c.once.Do(func() { close(c.consumed); <-c.proceed })
	}
	return n, err
}

func TestReceiveFirstByteConcurrentResetIsStale(t *testing.T) {
	local, remote := net.Pipe()
	defer remote.Close()
	delayed := &delayedFirstByteConn{Conn: local, consumed: make(chan struct{}), proceed: make(chan struct{})}
	backend := newPacketBackend(context.Background(), delayed, nil, nil)
	defer backend.Close()
	frame := bytes.Repeat([]byte{0xa5}, 64)
	packet := make([]byte, 4+len(frame))
	binary.BigEndian.PutUint32(packet, uint32(len(frame)))
	copy(packet[4:], frame)
	type result struct {
		data  []byte
		epoch uint64
		err   error
	}
	done := make(chan result, 1)
	go func() { data, epoch, err := backend.readFrame(); done <- result{data, epoch, err} }()
	go func() { _, _ = remote.Write(packet) }()
	select {
	case <-delayed.consumed:
	case <-time.After(time.Second):
		t.Fatal("first byte was not read")
	}
	backend.DiscardPendingPackets()
	close(delayed.proceed)
	select {
	case got := <-done:
		if got.err != nil || got.epoch != 0 || !bytes.Equal(got.data, frame) {
			t.Fatalf("racing frame: epoch %d error %v", got.epoch, got.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("racing frame did not complete")
	}
	go func() { data, epoch, err := backend.readFrame(); done <- result{data, epoch, err} }()
	go func() { _, _ = remote.Write(packet) }()
	select {
	case got := <-done:
		if got.err != nil || got.epoch != 1 || !bytes.Equal(got.data, frame) {
			t.Fatalf("post-reset frame: epoch %d error %v", got.epoch, got.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("post-reset frame did not complete")
	}
}

// A guest TX chain shorter than an Ethernet header is completed as a device
// TX drop. It must not reach the stream backend, whose bare EINVAL the
// control server would classify as adapter validation and fail the queue.
func TestRuntTransmitCompletesWithoutAdapterValidationFailure(t *testing.T) {
	mem := make(msixMemory, 0x8000)
	regs, err := NewRegisterRegion(0, mem, [6]byte{2}, testIRQ{})
	if err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	defer right.Close()
	backend := newPacketBackend(context.Background(), left, nil, nil)
	defer backend.Close()
	if err := regs.EnableIO(backend, 2); err != nil {
		t.Fatal(err)
	}
	var config [256]byte
	var msixBAR [4096]byte
	write := func(offset, value uint32) {
		t.Helper()
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], value)
		reply, errno, err := controlRequest(context.Background(), regionMessage(10, 0, uint64(offset), 4, b[:]...), nil, regs, &config, nil, &msixBAR, 2)
		if err != nil || errno != 0 || len(reply) != 16 {
			t.Fatalf("register %#x: reply=%x errno=%d err=%v", offset, reply, errno, err)
		}
	}
	write(ena.RegSQBaseLow, 0x1000)
	write(ena.RegCQBaseLow, 0x2000)
	write(ena.RegSQCaps, 64<<16|8)
	write(ena.RegCQCaps, 64<<16|8)
	admin := func(slot int, cmd []byte) {
		t.Helper()
		copy(mem[0x1000+slot*64:], cmd)
		write(ena.RegAdminDoorbell, uint32(slot+1))
		if reply := mem[0x2000+slot*64:]; reply[2] != 0 || reply[3] != 1 {
			t.Fatalf("admin command %d: %x", slot, reply[:16])
		}
	}
	cq := make([]byte, 64)
	cq[2], cq[3], cq[4], cq[5] = 3, 1, 0x20, 2
	binary.LittleEndian.PutUint16(cq[6:], 8)
	binary.LittleEndian.PutUint32(cq[8:], 1)
	binary.LittleEndian.PutUint32(cq[12:], 0x5000)
	admin(0, cq)
	sq := make([]byte, 64)
	sq[2], sq[3], sq[4], sq[6], sq[7] = 1, 1, 0x20, 1, 1
	binary.LittleEndian.PutUint16(sq[10:], 8)
	binary.LittleEndian.PutUint32(sq[12:], 0x4000)
	admin(1, sq)
	copy(mem[0x6000:], bytes.Repeat([]byte{0xa5}, 64))
	for i, length := range []uint32{13, 60} {
		binary.LittleEndian.PutUint32(mem[0x4000+i*16:], length|1<<24|1<<26|1<<27|1<<28)
		binary.LittleEndian.PutUint32(mem[0x4004+i*16:], uint32(20+i)<<22)
		binary.LittleEndian.PutUint32(mem[0x4008+i*16:], 0x6000)
		write(ena.SQDoorbellBase, uint32(i+1))
		if cqe := mem[0x5000+i*8:]; binary.LittleEndian.Uint16(cqe) != uint16(20+i) || cqe[3] != 1 {
			t.Fatalf("completion for %d-byte chain: %x", length, cqe[:8])
		}
	}
	if len(backend.tx) != 1 || len(<-backend.tx) != 60 {
		t.Fatal("runt reached the stream backend or the following frame was lost")
	}
	stats := make([]byte, 64)
	stats[2], stats[3] = 11, 1
	admin(2, stats)
	if drops := binary.LittleEndian.Uint64(mem[0x2080+8+5*8:]); drops != 1 {
		t.Fatalf("guest-visible TX drops = %d, want 1", drops)
	}
}
