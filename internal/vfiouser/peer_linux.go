// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

// Package vfiouser implements transport primitives for a separately hosted PCI
// device. It does not itself implement a PCI device or own VM memory.
package vfiouser

// Message framing and descriptor passing follow the public vfio-user protocol:
// https://www.qemu.org/docs/master/interop/vfio-user.html
import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	headerSize = 16
	// Default maximum data transfer plus the common and DMA headers.
	maxMessage  = MaxDMATransfer + headerSize + 16
	maxFDs      = MaxMessageFDs
	maxPending  = 128
	requestSize = 128
	flagReply   = uint32(1)
	flagNoReply = uint32(1 << 4)
	flagError   = uint32(1 << 5)
)

// MaxMessageFDs is the maximum number of descriptors this peer can receive
// or send in one message. Negotiation must not advertise a higher limit.
const MaxMessageFDs = 16

var ErrClosed = errors.New("vfio-user connection closed")
var ErrBackpressure = errors.New("vfio-user request limit reached")
var ErrOutboundDisabled = errors.New("vfio-user outbound calls disabled by request backpressure")

// RemoteError reports a peer's error reply. Errno can be zero when the peer
// reports an error without a more specific Unix error code.
type RemoteError struct {
	Command uint16
	Errno   uint32
}

func (e *RemoteError) Error() string {
	return fmt.Sprintf("vfio-user command %d failed: errno %d", e.Command, e.Errno)
}

func (e *RemoteError) Unwrap() error {
	if e.Errno == 0 {
		return nil
	}
	return syscall.Errno(e.Errno)
}

// Message owns its descriptors. A recipient must close every descriptor it
// does not transfer elsewhere, including descriptors in an error response.
type Message struct {
	ID, Command  uint16
	Flags, Errno uint32
	Data         []byte
	FDs          []int
}

func (m *Message) CloseFDs() {
	for _, fd := range m.FDs {
		_ = unix.Close(fd)
	}
	m.FDs = nil
}

type callResult struct {
	msg Message
	err error
}
type call struct {
	ch        chan callResult
	abandoned bool
	command   uint16
}

// Peer multiplexes inbound requests and replies on one Unix stream. The user
// must continue processing inbound requests while waiting for Call: the protocol
// permits both peers to issue commands at once. By default, a full request
// queue faults the connection instead of blocking its reply reader. An owner
// can opt into blocking only when outbound calls are disabled on that peer.
//
// Close closes the socket, fails pending calls, closes undelivered descriptors,
// and waits for the reader. Callers own messages already returned by Receive or
// Call. The peer does not implement version negotiation or device semantics;
// the owner must negotiate limits compatible with this peer's message and FD
// bounds before accepting device traffic.
type Peer struct {
	conn          *net.UnixConn
	raw           syscall.RawConn
	writeMu       sync.Mutex
	mu            sync.Mutex
	pending       map[uint16]*call
	next          uint16
	failure       error
	requests      chan Message
	spaceReady    chan struct{}
	blockRequests bool
	done          chan struct{}
	readerDone    chan struct{}
}

// NewPeer takes ownership of an already connected Unix stream.
func NewPeer(conn *net.UnixConn) (*Peer, error) {
	if conn == nil {
		return nil, errors.New("nil vfio-user socket")
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	p := &Peer{conn: conn, raw: raw, pending: make(map[uint16]*call), requests: make(chan Message, requestSize), spaceReady: make(chan struct{}, 1), done: make(chan struct{}), readerDone: make(chan struct{})}
	go p.readLoop()
	return p, nil
}

func (p *Peer) fail(err error) {
	if err == nil {
		err = ErrClosed
	}
	p.mu.Lock()
	if p.failure != nil {
		p.mu.Unlock()
		return
	}
	p.failure = err
	close(p.done)
	_ = p.conn.Close()
	for id, pending := range p.pending {
		delete(p.pending, id)
		if !pending.abandoned {
			pending.ch <- callResult{err: err}
		}
	}
	for {
		select {
		case m := <-p.requests:
			m.CloseFDs()
		default:
			p.mu.Unlock()
			return
		}
	}
}

// EnableRequestBackpressure makes a full inbound queue pause socket reads
// instead of closing the connection. It permanently disables outbound Call on
// this peer, because a blocked reader could otherwise prevent its reply from
// being received. Enable it before starting device traffic; shared-memory DMA
// or a separate peer is required for any server-originated DMA requests.
func (p *Peer) EnableRequestBackpressure() error {
	if p == nil {
		return ErrClosed
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failure != nil {
		return p.failure
	}
	if len(p.pending) != 0 {
		return ErrBackpressure
	}
	p.blockRequests = true
	return nil
}

// Close stops all protocol I/O. It is safe to call concurrently and repeatedly.
func (p *Peer) Close() error {
	if p == nil {
		return ErrClosed
	}
	p.fail(ErrClosed)
	<-p.readerDone
	return nil
}

// Done closes when the connection fails or is closed. Owners of paired
// channels should close the other channel as soon as either one ends.
func (p *Peer) Done() <-chan struct{} { return p.done }

// Receive returns one client request. The returned message owns its FDs.
func (p *Peer) Receive(ctx context.Context) (Message, error) {
	if p == nil || ctx == nil {
		return Message{}, ErrClosed
	}
	select {
	case <-ctx.Done():
		return Message{}, ctx.Err()
	case <-p.done:
		p.mu.Lock()
		err := p.failure
		p.mu.Unlock()
		return Message{}, err
	case m := <-p.requests:
		select {
		case p.spaceReady <- struct{}{}:
		default:
		}
		return m, nil
	}
}

// Reply acknowledges an incoming request. NoReply requests cannot be replied
// to. errno is a positive Unix errno, or zero on success; error replies carry
// no data or descriptors. Outbound descriptors remain owned by the caller.
func (p *Peer) Reply(request Message, data []byte, fds []int, errno uint32) error {
	if request.Flags&15 != 0 || request.Flags&flagNoReply != 0 || len(data) > maxMessage-headerSize || len(fds) > maxFDs || (errno != 0 && (len(data) != 0 || len(fds) != 0)) {
		return errors.New("invalid vfio-user reply")
	}
	flags := flagReply
	if errno != 0 {
		flags |= flagError
	}
	err := p.send(Message{ID: request.ID, Command: request.Command, Flags: flags, Errno: errno, Data: data, FDs: fds})
	if err != nil {
		p.fail(err)
	}
	return err
}

// Call sends a server-originated command and waits for its matching reply.
// Cancellation after sending does not cancel the peer's operation: the ID is
// reserved until the late reply arrives or the connection closes. In that case
// any descriptors in the late reply are closed by the peer. Cancellation while
// sending closes the connection, since a partially written message cannot be
// safely removed from a stream. Cancellation racing with send completion may
// also close the connection.
func (p *Peer) Call(ctx context.Context, command uint16, data []byte) (Message, error) {
	if p == nil || ctx == nil {
		return Message{}, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return Message{}, err
	}
	if len(data) > maxMessage-headerSize {
		return Message{}, errors.New("vfio-user message too large")
	}
	p.mu.Lock()
	if p.failure != nil {
		err := p.failure
		p.mu.Unlock()
		return Message{}, err
	}
	if p.blockRequests {
		p.mu.Unlock()
		return Message{}, ErrOutboundDisabled
	}
	if len(p.pending) >= maxPending {
		p.mu.Unlock()
		return Message{}, ErrBackpressure
	}
	var id uint16
	for {
		id = p.next
		p.next++
		if _, exists := p.pending[id]; !exists {
			break
		}
	}
	c := &call{ch: make(chan callResult, 1), command: command}
	p.pending[id] = c
	p.mu.Unlock()
	stopCancel := context.AfterFunc(ctx, func() { p.fail(ctx.Err()) })
	err := p.send(Message{ID: id, Command: command, Data: data})
	stopCancel()
	if err != nil {
		p.fail(err)
		if ctx.Err() != nil {
			return Message{}, ctx.Err()
		}
		return Message{}, err
	}
	select {
	case r := <-c.ch:
		return r.msg, r.err
	case <-ctx.Done():
		p.mu.Lock()
		if _, stillPending := p.pending[id]; stillPending {
			c.abandoned = true
			p.mu.Unlock()
		} else {
			p.mu.Unlock()
			r := <-c.ch
			r.msg.CloseFDs()
		}
		return Message{}, ctx.Err()
	}
}

func (p *Peer) send(m Message) error {
	if len(m.Data) > maxMessage-headerSize || len(m.FDs) > maxFDs {
		return errors.New("vfio-user message too large")
	}
	buf := make([]byte, headerSize+len(m.Data))
	binary.LittleEndian.PutUint16(buf, m.ID)
	binary.LittleEndian.PutUint16(buf[2:], m.Command)
	binary.LittleEndian.PutUint32(buf[4:], uint32(len(buf)))
	binary.LittleEndian.PutUint32(buf[8:], m.Flags)
	binary.LittleEndian.PutUint32(buf[12:], m.Errno)
	copy(buf[headerSize:], m.Data)
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	select {
	case <-p.done:
		return ErrClosed
	default:
	}
	var oob []byte
	if len(m.FDs) != 0 {
		oob = unix.UnixRights(m.FDs...)
	}
	n, oobn, err := p.conn.WriteMsgUnix(buf, oob, nil)
	if err != nil {
		return err
	}
	if n == 0 || (len(oob) != 0 && oobn != len(oob)) {
		return io.ErrShortWrite
	}
	buf = buf[n:]
	for len(buf) != 0 {
		n, err = p.conn.Write(buf)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		buf = buf[n:]
	}
	return nil
}

// readPart receives exactly the specified bytes without reading into the next
// message. MSG_CMSG_CLOEXEC makes descriptor installation safe across exec.
func (p *Peer) readPart(buf []byte, fds *[]int) error {
	for len(buf) != 0 {
		var n, oobn, flags int
		var recvErr error
		oob := make([]byte, unix.CmsgSpace(maxFDs*4))
		err := p.raw.Read(func(fd uintptr) bool {
			for {
				n, oobn, flags, _, recvErr = unix.Recvmsg(int(fd), buf, oob, unix.MSG_CMSG_CLOEXEC)
				if recvErr != unix.EINTR {
					break
				}
			}
			return recvErr != unix.EAGAIN && recvErr != unix.EWOULDBLOCK
		})
		if err != nil {
			return err
		}
		if recvErr != nil {
			return recvErr
		}
		if oobn > 0 {
			msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
			if err != nil {
				return err
			}
			for _, msg := range msgs {
				rights, err := unix.ParseUnixRights(&msg)
				if err != nil {
					return err
				}
				*fds = append(*fds, rights...)
			}
		}
		if flags&unix.MSG_CTRUNC != 0 || len(*fds) > maxFDs {
			return errors.New("vfio-user descriptor limit exceeded")
		}
		if n == 0 {
			return io.EOF
		}
		buf = buf[n:]
	}
	return nil
}

func (p *Peer) readLoop() {
	defer close(p.readerDone)
	for {
		p.mu.Lock()
		blocked := p.blockRequests && len(p.requests) == cap(p.requests)
		p.mu.Unlock()
		if blocked {
			select {
			case <-p.spaceReady:
				continue
			case <-p.done:
				return
			}
		}
		var hdr [headerSize]byte
		m := Message{}
		if err := p.readPart(hdr[:], &m.FDs); err != nil {
			m.CloseFDs()
			p.fail(err)
			return
		}
		m.ID, m.Command = binary.LittleEndian.Uint16(hdr[:]), binary.LittleEndian.Uint16(hdr[2:])
		size := binary.LittleEndian.Uint32(hdr[4:])
		m.Flags, m.Errno = binary.LittleEndian.Uint32(hdr[8:]), binary.LittleEndian.Uint32(hdr[12:])
		kind := m.Flags & 15
		if size < headerSize || size > maxMessage || (kind != 0 && kind != flagReply) || m.Flags & ^uint32(15|flagNoReply|flagError) != 0 ||
			(kind == 0 && (m.Flags&flagError != 0 || m.Errno != 0)) ||
			(kind == flagReply && (m.Flags&flagNoReply != 0 || (m.Flags&flagError == 0 && m.Errno != 0))) {
			m.CloseFDs()
			p.fail(errors.New("invalid vfio-user message header"))
			return
		}
		m.Data = make([]byte, int(size)-headerSize)
		if err := p.readPart(m.Data, &m.FDs); err != nil {
			m.CloseFDs()
			p.fail(err)
			return
		}
		if kind == flagReply && m.Flags&flagError != 0 && (len(m.Data) != 0 || len(m.FDs) != 0) {
			m.CloseFDs()
			p.fail(errors.New("vfio-user error reply has a payload"))
			return
		}
		p.mu.Lock()
		if p.failure != nil {
			p.mu.Unlock()
			m.CloseFDs()
			return
		}
		if kind == flagReply {
			pending := p.pending[m.ID]
			if pending == nil {
				p.mu.Unlock()
				m.CloseFDs()
				p.fail(fmt.Errorf("unexpected vfio-user reply ID %d", m.ID))
				return
			}
			if pending.command != m.Command {
				p.mu.Unlock()
				m.CloseFDs()
				p.fail(fmt.Errorf("vfio-user reply command mismatch for ID %d", m.ID))
				return
			}
			delete(p.pending, m.ID)
			if pending.abandoned {
				m.CloseFDs()
			} else {
				var remoteErr error
				if m.Flags&flagError != 0 {
					remoteErr = &RemoteError{Command: m.Command, Errno: m.Errno}
				}
				pending.ch <- callResult{msg: m, err: remoteErr}
			}
			p.mu.Unlock()
			continue
		}
		select {
		case p.requests <- m:
			p.mu.Unlock()
		default:
			p.mu.Unlock()
			m.CloseFDs()
			p.fail(errors.New("vfio-user request queue exhausted"))
			return
		}
	}
}
