// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package gvnicvfio

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"pouf/internal/gce/gvnic"
	"pouf/internal/vfiouser"
)

type testIO struct {
	mu       sync.Mutex
	frames   [][]byte
	vectors  []uint32
	resets   int
	discards int
}

func (i *testIO) SendPacket(frame []byte) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.frames = append(i.frames, append([]byte(nil), frame...))
	return nil
}
func (i *testIO) DiscardPendingPackets() { i.mu.Lock(); defer i.mu.Unlock(); i.discards++ }
func (i *testIO) ResetPending()          { i.mu.Lock(); defer i.mu.Unlock(); i.resets++ }
func (i *testIO) Notify(v uint32)        { i.mu.Lock(); defer i.mu.Unlock(); i.vectors = append(i.vectors, v) }

func TestQueueDoorbellsAndPacketDMA(t *testing.T) {
	mem := make(ram, 0xc000)
	regs, err := NewRegisterRegion(mem, [6]byte{2})
	if err != nil {
		t.Fatal(err)
	}
	transport := &testIO{}
	if err := regs.EnableNetwork(3, transport, transport); err != nil {
		t.Fatal(err)
	}
	write := func(region uint32, offset uint64, value uint32) {
		t.Helper()
		var data [4]byte
		binary.BigEndian.PutUint32(data[:], value)
		m := request(10, region, offset, 4, data[:]...)
		var err error
		if region == 0 {
			_, err = regs.Handle(m)
		} else {
			_, err = regs.Doorbell(m)
		}
		if err != nil {
			t.Fatalf("write region %d offset %#x: %v", region, offset, err)
		}
	}
	write(0, gvnic.RegAdminPFN, 1)
	be := binary.BigEndian
	be.PutUint64(mem[0x4000:], 0x9000)
	be.PutUint64(mem[0x4008:], 0xa000)
	command := func(index int, opcode uint32) []byte {
		c := mem[0x1000+index*64 : 0x1040+index*64]
		be.PutUint32(c, opcode)
		return c
	}
	submit := func(index int) {
		write(0, gvnic.RegAdminDoorbell, uint32(index+1))
		if status := be.Uint32(mem[0x1004+index*64:]); status != gvnic.StatusPassed {
			t.Fatalf("admin %d status %#x", index, status)
		}
	}
	for i := 0; i < 2; i++ {
		c := command(i, 3)
		be.PutUint32(c[8:], uint32(i+1))
		be.PutUint32(c[12:], 1)
		be.PutUint64(c[16:], 0x4000+uint64(i)*8)
		submit(i)
	}
	c := command(2, 2)
	be.PutUint64(c[8:], 0x2000)
	be.PutUint64(c[16:], 0x3000)
	be.PutUint32(c[24:], 2)
	be.PutUint32(c[28:], 2)
	be.PutUint32(c[32:], 64)
	be.PutUint32(c[36:], 1)
	c[40] = 2
	submit(2)
	c = command(3, 5)
	be.PutUint64(c[16:], 0x5000)
	be.PutUint64(c[24:], 0x6000)
	be.PutUint32(c[32:], 1)
	be.PutUint16(c[48:], 4)
	submit(3)
	c = command(4, 6)
	be.PutUint32(c[20:], 1)
	be.PutUint64(c[24:], 0x7000)
	be.PutUint64(c[32:], 0x8000)
	be.PutUint64(c[40:], 0x8400)
	be.PutUint32(c[48:], 2)
	be.PutUint16(c[52:], 4)
	be.PutUint16(c[54:], 2048)
	submit(4)
	c = command(5, 12)
	be.PutUint64(c[8:], 200)
	be.PutUint64(c[16:], 0xb000)
	be.PutUint64(c[24:], 20)
	submit(5)
	backend := &packetBackend{}
	backend.rxEpoch.Store(1)
	frame := bytes.Repeat([]byte{0xa5}, 60)
	if accepted, stale, err := regs.receiveEpoch(frame, backend, 1); accepted || stale || !errors.Is(err, gvnic.ErrNoReceiveBuffer) {
		t.Fatalf("unbuffered frame: accepted=%v stale=%v err=%v", accepted, stale, err)
	}
	_, statsToken := regs.StatsSchedule()
	if err := regs.RefreshStatsIfCurrent(statsToken); err != nil || be.Uint32(mem[0xb098:]) != 66 || be.Uint64(mem[0xb0a0:]) != 1 {
		t.Fatalf("no-buffer drop not reported: %x %v", mem[0xb098:0xb0a8], err)
	}
	write(2, 0, gvnic.IRQACK|gvnic.IRQEvent)
	write(2, 4, gvnic.IRQACK|gvnic.IRQEvent)
	write(2, 12, 1)
	copy(mem[0x9000:], frame)
	desc := mem[0x6000:0x6010]
	desc[3] = 1
	be.PutUint16(desc[4:], uint16(len(frame)))
	be.PutUint16(desc[6:], uint16(len(frame)))
	write(2, 8, 1)
	if len(transport.frames) != 1 || !bytes.Equal(transport.frames[0], frame) || be.Uint32(mem[0x2000:]) != 1 {
		t.Fatal("TX packet or completion missing")
	}
	if accepted, stale, err := regs.receiveEpoch(frame, backend, 0); accepted || !stale || err != nil {
		t.Fatalf("stale RX accepted=%v stale=%v err=%v", accepted, stale, err)
	}
	if err := regs.RefreshStatsIfCurrent(statsToken); err != nil || be.Uint64(mem[0xb0a0:]) != 1 {
		t.Fatalf("stale frame changed drop counter: %d %v", be.Uint64(mem[0xb0a0:]), err)
	}
	if !bytes.Equal(mem[0xa002:0xa002+len(frame)], make([]byte, len(frame))) {
		t.Fatal("stale RX modified guest memory")
	}
	if accepted, err := regs.Receive(frame); !accepted || err != nil {
		t.Fatalf("RX accepted=%t err=%v", accepted, err)
	}
	if !bytes.Equal(mem[0xa002:0xa002+len(frame)], frame) || !bytes.Equal([]byte{byte(transport.vectors[0]), byte(transport.vectors[1])}, []byte{1, 2}) {
		t.Fatalf("RX data or interrupts: %v", transport.vectors)
	}
	write(0, gvnic.RegAdminPFN, 0)
	if transport.resets != 1 || transport.discards != 1 {
		t.Fatal("guest reset did not clear pending interrupts")
	}
	write(0, gvnic.RegAdminPFN, 1)
	regs.Reset()
	if transport.resets != 2 || transport.discards != 2 {
		t.Fatal("device reset did not clear pending interrupts")
	}
	if _, err := regs.Doorbell(request(10, 2, 8, 4, 0, 0, 0, 1)); err == nil {
		t.Fatal("reset retained queue")
	}
}

func TestPacketBackendBackpressureAndOwnership(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	backend := newPacketBackend(context.Background(), left, nil, nil)
	defer backend.Close()
	frame := bytes.Repeat([]byte{0x73}, 64)
	for i := 0; i < cap(backend.tx); i++ {
		if err := backend.SendPacket(frame); err != nil {
			t.Fatalf("queue frame %d: %v", i, err)
		}
	}
	frame[0] = 0
	if err := backend.SendPacket(frame); !errors.Is(err, errBackpressure) {
		t.Fatalf("full queue: %v", err)
	}
	if queued := <-backend.tx; queued[0] != 0x73 {
		t.Fatal("queued frame aliases caller")
	}
	backend.DiscardPendingPackets()
	if len(backend.tx) != 0 {
		t.Fatal("reset retained queued packets")
	}
	if err := backend.SendPacket(frame); err != nil {
		t.Fatalf("send after reset: %v", err)
	}

	if err := backend.SendPacket(make([]byte, 13)); !errors.Is(err, unix.EINVAL) {
		t.Fatalf("short frame: %v", err)
	}
	backend.cancel()
	if err := backend.SendPacket(frame); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled sender: %v", err)
	}
}

type observedReadConn struct {
	net.Conn
	reads         int
	first, second chan struct{}
}

func (c *observedReadConn) Read(p []byte) (int, error) {
	c.reads++
	if c.reads == 1 && c.first != nil {
		close(c.first)
	}
	if c.reads == 2 && c.second != nil {
		close(c.second)
	}
	return c.Conn.Read(p)
}

func TestReceiveFrameResetBoundary(t *testing.T) {
	for _, mode := range []string{"transport", "guest-pfn", "guest-status", "guest-status-inactive", "idle"} {
		t.Run(mode, func(t *testing.T) {
			left, right := net.Pipe()
			defer right.Close()
			conn := &observedReadConn{Conn: left, first: make(chan struct{}), second: make(chan struct{})}
			backend := newPacketBackend(context.Background(), conn, nil, nil)
			defer backend.Close()
			regs, err := NewRegisterRegion(make(ram, 0x5000), [6]byte{2})
			if err != nil {
				t.Fatal(err)
			}
			if err := regs.EnableNetwork(3, &testIO{}, backend); err != nil {
				t.Fatal(err)
			}
			if mode != "guest-status-inactive" {
				if _, err := regs.Handle(request(10, 0, gvnic.RegAdminPFN, 4, 0, 0, 0, 1)); err != nil {
					t.Fatal(err)
				}
			}
			type result struct {
				frame []byte
				epoch uint64
				err   error
			}
			results := make(chan result, 1)
			go func() { frame, epoch, err := backend.readFrame(); results <- result{frame, epoch, err} }()
			select {
			case <-conn.first:
			case <-time.After(time.Second):
				t.Fatal("reader did not start")
			}
			if mode != "idle" {
				if _, err := right.Write([]byte{0}); err != nil {
					t.Fatal(err)
				}
				select {
				case <-conn.second:
				case <-time.After(time.Second):
					t.Fatal("reader did not observe header")
				}
			}
			switch mode {
			case "guest-pfn":
				_, err = regs.Handle(request(10, 0, gvnic.RegAdminPFN, 4, 0, 0, 0, 0))
			case "guest-status", "guest-status-inactive":
				_, err = regs.Handle(request(10, 0, gvnic.RegDriverStatus, 4, 0, 0, 0, byte(gvnic.DriverStatusReset)))
			default:
				regs.Reset()
			}
			if err != nil {
				t.Fatal(err)
			}
			packet := bytes.Repeat([]byte{0x5a}, 60)
			header := []byte{0, 0, 0, 60}
			if mode != "idle" {
				header = header[1:]
			}
			if _, err := right.Write(append(header, packet...)); err != nil {
				t.Fatal(err)
			}
			got := <-results
			if got.err != nil || !bytes.Equal(got.frame, packet) {
				t.Fatalf("frame read: %v", got.err)
			}
			accepted, stale, err := regs.receiveEpoch(got.frame, backend, got.epoch)
			if mode == "idle" {
				if accepted || stale || !errors.Is(err, gvnic.ErrNoRXQueue) {
					t.Fatalf("new frame: accepted=%v stale=%v err=%v", accepted, stale, err)
				}
			} else if accepted || !stale || err != nil {
				t.Fatalf("old frame: accepted=%v stale=%v err=%v", accepted, stale, err)
			}
			if _, stale, err := regs.receiveEpoch(packet, backend, backend.rxEpoch.Load()); stale || !errors.Is(err, gvnic.ErrNoRXQueue) {
				t.Fatalf("current frame: stale=%v err=%v", stale, err)
			}
		})
	}
}

type observedConn struct {
	net.Conn
	once    sync.Once
	writing chan struct{}
}

func (c *observedConn) Write(data []byte) (int, error) {
	c.once.Do(func() { close(c.writing) })
	return c.Conn.Write(data)
}

func TestResetDropsQueuedFramesWithoutWaitingForInFlightWrite(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	conn := &observedConn{Conn: left, writing: make(chan struct{})}
	irq, err := vfiouser.NewIRQRelay(2, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer irq.Close()
	backend := newPacketBackend(context.Background(), conn, nil, irq)
	regs, err := NewRegisterRegion(make(ram, 0x5000), [6]byte{2})
	if err != nil {
		t.Fatal(err)
	}
	if err := regs.EnableNetwork(3, irqSink{irq}, backend); err != nil {
		t.Fatal(err)
	}
	backend.start(regs)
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
	done := make(chan struct{})
	go func() { regs.Reset(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("reset blocked on in-flight network write")
	}
	if err := backend.SendPacket(fresh); err != nil {
		t.Fatal(err)
	}
	if err := right.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, want := range [][]byte{first, fresh} {
		var hdr [4]byte
		if _, err := io.ReadFull(right, hdr[:]); err != nil {
			t.Fatal(err)
		}
		frame := make([]byte, binary.BigEndian.Uint32(hdr[:]))
		if _, err := io.ReadFull(right, frame); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(frame, want) {
			t.Fatalf("unexpected stream frame: %x", frame)
		}
	}
}

type rxFailureDevice struct {
	calls chan int
	n     int
}

func (d *rxFailureDevice) receiveEpoch([]byte, *packetBackend, uint64) (bool, bool, error) {
	d.n++
	d.calls <- d.n
	if d.n == 1 {
		return false, false, gvnic.ErrNoRXQueue
	}
	return false, false, gvnic.ErrQueue
}
func (*rxFailureDevice) PumpTX() error                                { return nil }
func (*rxFailureDevice) StatsSchedule() (uint64, gvnic.StatsToken)    { return 0, gvnic.StatsToken{} }
func (*rxFailureDevice) RefreshStatsIfCurrent(gvnic.StatsToken) error { return nil }

func TestReceiveWorkerStopsOnInvalidQueue(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	left, right := os.NewFile(uintptr(fds[0]), "server"), os.NewFile(uintptr(fds[1]), "client")
	defer right.Close()
	peerConn, err := net.FileConn(left)
	_ = left.Close()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := vfiouser.NewPeer(peerConn.(*net.UnixConn))
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	irq, err := vfiouser.NewIRQRelay(2, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer irq.Close()
	local, remote := net.Pipe()
	defer remote.Close()
	backend := newPacketBackend(context.Background(), local, peer, irq)
	dev := &rxFailureDevice{calls: make(chan int, 2)}
	backend.start(dev)
	defer backend.Close()
	frame := bytes.Repeat([]byte{0x5a}, 60)
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(frame)))
	for i := 1; i <= 2; i++ {
		if err := writeAll(remote, header[:]); err != nil {
			t.Fatal(err)
		}
		if err := writeAll(remote, frame); err != nil {
			t.Fatal(err)
		}
		select {
		case call := <-dev.calls:
			if call != i {
				t.Fatalf("call %d", call)
			}
		case <-time.After(time.Second):
			t.Fatal("frame not processed")
		}
		if i == 1 && backend.Err() != nil {
			t.Fatalf("missing queue was fatal: %v", backend.Err())
		}
	}
	select {
	case <-peer.Done():
	case <-time.After(time.Second):
		t.Fatal("invalid queue did not stop the endpoint")
	}
	if !errors.Is(backend.Err(), gvnic.ErrQueue) {
		t.Fatalf("invalid queue failure: %v", backend.Err())
	}
}

func TestTXObserverOnlyReportsAcceptedFrames(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	backend := newPacketBackend(context.Background(), left, nil, nil)
	defer backend.Close()
	var observed []uint32
	backend.onTX = func(queue uint32) { observed = append(observed, queue) }
	frame := bytes.Repeat([]byte{0x73}, 64)
	for i := 0; i < cap(backend.tx); i++ {
		if err := backend.SendPacketOnQueue(3, frame); err != nil {
			t.Fatal(err)
		}
	}
	if err := backend.SendPacketOnQueue(4, frame); !errors.Is(err, errBackpressure) {
		t.Fatalf("full queue: %v", err)
	}
	if len(observed) != cap(backend.tx) {
		t.Fatalf("observation count %d", len(observed))
	}
	for _, queue := range observed {
		if queue != 3 {
			t.Fatalf("unexpected queue %d", queue)
		}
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
