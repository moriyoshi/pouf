// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package gvnicvfio

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"pouf/internal/gce/gvnic"
	"pouf/internal/vfiouser"
)

// rawClient speaks vfio-user framing directly so a test can post requests
// without waiting for the server to drain them.
type rawClient struct {
	conn *net.UnixConn
	mu   sync.Mutex
}

func (c *rawClient) send(t *testing.T, id, command uint16, flags uint32, data []byte) {
	t.Helper()
	if err := c.write(id, command, flags, data); err != nil {
		t.Fatalf("send command %d: %v", command, err)
	}
}

// write is send without the testing dependency, for use off the test goroutine.
func (c *rawClient) write(id, command uint16, flags uint32, data []byte) error {
	buf := make([]byte, 16+len(data))
	binary.LittleEndian.PutUint16(buf, id)
	binary.LittleEndian.PutUint16(buf[2:], command)
	binary.LittleEndian.PutUint32(buf[4:], uint32(len(buf)))
	binary.LittleEndian.PutUint32(buf[8:], flags)
	copy(buf[16:], data)
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err := c.conn.Write(buf)
	return err
}

// receive returns one server message and any descriptors that arrived with it.
func (c *rawClient) receive() (id uint16, flags, errno uint32, data []byte, fds []int, err error) {
	var hdr [16]byte
	oob := make([]byte, unix.CmsgSpace(4*4))
	n, oobn, _, _, err := c.conn.ReadMsgUnix(hdr[:], oob)
	if err != nil {
		return 0, 0, 0, nil, nil, err
	}
	if oobn > 0 {
		msgs, perr := unix.ParseSocketControlMessage(oob[:oobn])
		if perr != nil {
			return 0, 0, 0, nil, nil, perr
		}
		for _, m := range msgs {
			rights, rerr := unix.ParseUnixRights(&m)
			if rerr == nil {
				fds = append(fds, rights...)
			}
		}
	}
	if _, err := io.ReadFull(c.conn, hdr[n:]); err != nil {
		return 0, 0, 0, nil, fds, err
	}
	size := binary.LittleEndian.Uint32(hdr[4:])
	data = make([]byte, int(size)-16)
	if _, err := io.ReadFull(c.conn, data); err != nil {
		return 0, 0, 0, nil, fds, err
	}
	return binary.LittleEndian.Uint16(hdr[:]), binary.LittleEndian.Uint32(hdr[8:]), binary.LittleEndian.Uint32(hdr[12:]), data, fds, nil
}

// A posted-write burst larger than the peer's request queue, arriving while
// the serve loop waits for a twin-socket DMA reply, must pause the control
// socket instead of closing the endpoint.
func TestControlPeerBackpressureSurvivesPostedBurst(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	serverFile, clientFile := os.NewFile(uintptr(fds[0]), "gvnic-server"), os.NewFile(uintptr(fds[1]), "gvnic-client")
	serverConn, err := net.FileConn(serverFile)
	_ = serverFile.Close()
	if err != nil {
		t.Fatal(err)
	}
	clientConn, err := net.FileConn(clientFile)
	_ = clientFile.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()
	peer, err := vfiouser.NewPeer(serverConn.(*net.UnixConn))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- ServeControl(ctx, peer, [6]byte{2, 0, 0, 0, 0, 1}) }()
	client := &rawClient{conn: clientConn.(*net.UnixConn)}
	_ = client.conn.SetDeadline(time.Now().Add(5 * time.Second))
	// A small send buffer makes the burst stall on the paused server reader
	// in every environment, so the stalled-sender path is always exercised.
	if err := client.conn.SetWriteBuffer(4096); err != nil {
		t.Fatal(err)
	}
	var nextID uint16
	call := func(command uint16, data []byte) ([]byte, uint32, []int) {
		t.Helper()
		nextID++
		client.send(t, nextID, command, 0, data)
		id, flags, errno, body, fds, err := client.receive()
		if err != nil {
			select {
			case serr := <-done:
				t.Fatalf("command %d: %v (endpoint: %v)", command, err, serr)
			case <-time.After(time.Second):
			}
			t.Fatalf("command %d: %v", command, err)
		}
		if id != nextID || flags&1 == 0 {
			t.Fatalf("unexpected message id=%d flags=%#x", id, flags)
		}
		return body, errno, fds
	}
	version := append(make([]byte, 4), []byte(`{"capabilities":{"max_dma_maps":4096,"twin_socket":{"supported":true}}}`)...)
	version = append(version, 0)
	_, errno, twinFDs := call(1, version)
	if errno != 0 || len(twinFDs) != 1 {
		t.Fatalf("version errno=%d fds=%d", errno, len(twinFDs))
	}
	twinFile := os.NewFile(uintptr(twinFDs[0]), "gvnic-twin")
	twinConn, err := net.FileConn(twinFile)
	_ = twinFile.Close()
	if err != nil {
		t.Fatal(err)
	}
	twin, err := vfiouser.NewPeer(twinConn.(*net.UnixConn))
	if err != nil {
		t.Fatal(err)
	}
	defer twin.Close()

	// Message-based guest memory is served on the twin socket. The first DMA
	// request is held until the burst has been posted on the control socket.
	mem := make(ram, 0x10000)
	binary.BigEndian.PutUint32(mem[0x1000:], 1)
	binary.BigEndian.PutUint64(mem[0x1008:], 0x3000)
	binary.BigEndian.PutUint32(mem[0x1010:], 1)
	binary.BigEndian.PutUint32(mem[0x1014:], 40)
	var memMu sync.Mutex
	blocked, release := make(chan struct{}), make(chan struct{})
	go func() {
		first := true
		for {
			m, err := twin.Receive(ctx)
			if err != nil {
				return
			}
			if first {
				first = false
				close(blocked)
				<-release
			}
			if len(m.Data) < 16 {
				_ = twin.Reply(m, nil, nil, uint32(unix.EINVAL))
				continue
			}
			addr, size := binary.LittleEndian.Uint64(m.Data), binary.LittleEndian.Uint64(m.Data[8:])
			reply := append([]byte(nil), m.Data[:16]...)
			memMu.Lock()
			ok := true
			switch {
			case m.Command == 11 && mem.ReadGuest(addr, make([]byte, size)) == nil:
				reply = append(reply, mem[addr:addr+size]...)
			case m.Command == 12 && uint64(len(m.Data)-16) == size && mem.WriteGuest(addr, m.Data[16:]) == nil:
			default:
				ok = false
			}
			memMu.Unlock()
			if !ok {
				_ = twin.Reply(m, nil, nil, uint32(unix.EFAULT))
				continue
			}
			_ = twin.Reply(m, reply, nil, 0)
		}
	}()

	dmaMap := make([]byte, 32)
	binary.LittleEndian.PutUint32(dmaMap, 32)
	binary.LittleEndian.PutUint32(dmaMap[4:], 3)
	binary.LittleEndian.PutUint64(dmaMap[24:], uint64(len(mem)))
	if _, errno, _ := call(2, dmaMap); errno != 0 {
		t.Fatalf("message DMA map over twin socket: errno=%d", errno)
	}
	for _, m := range []vfiouser.Message{
		request(10, 0, gvnic.RegAdminLength, 2, 0x10, 0),
		request(10, 0, gvnic.RegAdminBaseLow, 4, 0, 0, 0x10, 0),
		request(10, 0, gvnic.RegDriverStatus, 4, 0, 0, 0, 1),
	} {
		if _, errno, _ := call(m.Command, m.Data); errno != 0 {
			t.Fatalf("setup errno=%d", errno)
		}
	}
	doorbell := request(10, 0, gvnic.RegAdminDoorbell, 4, 0, 0, 0, 1)
	nextID++
	client.send(t, nextID, doorbell.Command, 0x10, doorbell.Data)
	select {
	case <-blocked:
	case <-ctx.Done():
		t.Fatal("admin doorbell did not issue DMA")
	}
	// The serve loop is now waiting for the held DMA read. Post more writes
	// than the peer's 128-entry request queue from another goroutine: once
	// the queue is full, backpressure stops the server reader, and the rest
	// only fit in the kernel socket buffer if it happens to be large enough.
	const burst = 300
	version1 := request(10, 0, gvnic.RegDriverVersion, 1, 2)
	var sent atomic.Int32
	burstDone := make(chan error, 1)
	base := nextID
	nextID += burst
	go func() {
		for i := uint16(1); i <= burst; i++ {
			if err := client.write(base+i, version1.Command, 0x10, version1.Data); err != nil {
				burstDone <- fmt.Errorf("posted write %d: %w", i, err)
				return
			}
			sent.Add(1)
		}
		burstDone <- nil
	}()
	// Release the DMA only after more than a queue's worth of writes has
	// been sent while the loop is busy and the sender has either finished or
	// stalled on a full socket (the server reader is paused).
	var burstErr error
	joined := false
	last, stable := int32(-1), time.Now()
	deadline := time.Now().Add(3 * time.Second)
	for !joined {
		select {
		case burstErr = <-burstDone:
			joined = true
			continue
		case <-time.After(5 * time.Millisecond):
		}
		now := time.Now()
		if n := sent.Load(); n != last {
			last, stable = n, now
		} else if n > 128 && now.Sub(stable) >= 50*time.Millisecond {
			break
		}
		if now.After(deadline) {
			t.Fatalf("posted burst stalled after %d writes", sent.Load())
		}
	}
	if n := sent.Load(); burstErr == nil && n <= 128 {
		t.Fatalf("only %d posted writes were sent while the serve loop was busy", n)
	}
	t.Logf("%d of %d posted writes sent before DMA release", sent.Load(), burst)
	close(release)
	if !joined {
		select {
		case burstErr = <-burstDone:
		case <-ctx.Done():
			t.Fatal("posted burst did not drain after DMA release")
		}
	}
	if burstErr != nil {
		t.Fatalf("burst while the serve loop was busy: %v (sent %d)", burstErr, sent.Load())
	}
	if n := sent.Load(); n != burst {
		t.Fatalf("sent %d of %d posted writes", n, burst)
	}
	counter := request(9, 0, gvnic.RegAdminEventCounter, 4)
	body, errno, _ := call(counter.Command, counter.Data)
	if errno != 0 || len(body) != 20 || binary.BigEndian.Uint32(body[16:]) != 1 {
		t.Fatalf("event counter errno=%d body=%x", errno, body)
	}
	memMu.Lock()
	status := binary.BigEndian.Uint32(mem[0x1004:])
	memMu.Unlock()
	if status != gvnic.StatusPassed {
		t.Fatal("admin discovery status was not published")
	}
	_ = client.conn.Close()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, net.ErrClosed) {
			t.Fatalf("endpoint: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("endpoint did not stop")
	}
}

// Without a twin socket the backpressured control peer cannot carry message
// DMA; a non-shared mapping must fail explicitly instead of blocking.
func TestControlPeerSingleSocketMessageDMAFailsExplicitly(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	serverFile, clientFile := os.NewFile(uintptr(fds[0]), "gvnic-server"), os.NewFile(uintptr(fds[1]), "gvnic-client")
	serverConn, err := net.FileConn(serverFile)
	_ = serverFile.Close()
	if err != nil {
		t.Fatal(err)
	}
	clientConn, err := net.FileConn(clientFile)
	_ = clientFile.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()
	peer, err := vfiouser.NewPeer(serverConn.(*net.UnixConn))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- ServeControl(ctx, peer, [6]byte{2, 0, 0, 0, 0, 1}) }()
	client := &rawClient{conn: clientConn.(*net.UnixConn)}
	_ = client.conn.SetDeadline(time.Now().Add(5 * time.Second))
	var nextID uint16
	call := func(command uint16, data []byte) uint32 {
		t.Helper()
		nextID++
		client.send(t, nextID, command, 0, data)
		_, _, errno, _, fds, err := client.receive()
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
		if err != nil {
			t.Fatalf("command %d: %v", command, err)
		}
		return errno
	}
	version := append(make([]byte, 4), []byte(`{"capabilities":{"max_dma_maps":4096}}`)...)
	if errno := call(1, append(version, 0)); errno != 0 {
		t.Fatalf("version errno=%d", errno)
	}
	dmaMap := make([]byte, 32)
	binary.LittleEndian.PutUint32(dmaMap, 32)
	binary.LittleEndian.PutUint32(dmaMap[4:], 3)
	binary.LittleEndian.PutUint64(dmaMap[24:], 0x10000)
	if errno := call(2, dmaMap); errno != 0 {
		t.Fatalf("DMA map errno=%d", errno)
	}
	for _, m := range []vfiouser.Message{
		request(10, 0, gvnic.RegAdminLength, 2, 0x10, 0),
		request(10, 0, gvnic.RegAdminBaseLow, 4, 0, 0, 0x10, 0),
		request(10, 0, gvnic.RegDriverStatus, 4, 0, 0, 0, 1),
	} {
		if errno := call(m.Command, m.Data); errno != 0 {
			t.Fatalf("setup errno=%d", errno)
		}
	}
	doorbell := request(10, 0, gvnic.RegAdminDoorbell, 4, 0, 0, 0, 1)
	nextID++
	client.send(t, nextID, doorbell.Command, 0x10, doorbell.Data)
	select {
	case err := <-done:
		if !errors.Is(err, vfiouser.ErrOutboundDisabled) {
			t.Fatalf("endpoint: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("message DMA on the control socket did not fail")
	}
}
