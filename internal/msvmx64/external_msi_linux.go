// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package msvmx64

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	"pouf/internal/vfiouser"
)

// This private diagnostic uses qtest to deliver an external MSI. Its PCI
// modes also configure a guest-visible device without synchronization with
// guest drivers. The direct mode avoids that race, but qtest is a testing
// interface, not a production interrupt API or a replacement for SynIC.
type externalMSIBridge struct {
	cancel       context.CancelFunc
	dispatch     *vfiouser.InterruptDispatcher
	endpoint     *vfiouser.InterruptEndpoint
	wg           sync.WaitGroup
	mu           sync.Mutex
	err          error
	deliveries   atomic.Uint64
	memoryWrites atomic.Uint64
	routes       atomic.Uint64
	broker       *externalQtestBroker
}

// externalQtestBroker grants exclusive use of the one qtest stream. A lease
// covers a whole operation, including multi-command device transactions.
type externalQtestBroker struct {
	ready chan *externalQtest
}

func (b *externalQtestBroker) acquire(ctx context.Context) (*externalQtest, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case q := <-b.ready:
		if err := ctx.Err(); err != nil {
			b.ready <- q
			return nil, err
		}
		return q, nil
	}
}

// writeGuest serves the experimental worker-side memory bridge. The caller
// must validate the physical range, avoid vCPU callback deadlocks, and
// stop and reap QEMU before releasing guest RAM on any ambiguous failure.
// Closing the stream after an error prevents reuse of a delayed response.
func (b *externalQtestBroker) writeGuest(ctx context.Context, address uint64, data []byte) error {
	if ctx == nil || len(data) == 0 || len(data) > vfiouser.MaxDMATransfer || uint64(len(data)) > ^uint64(0)-address {
		return unix.EINVAL
	}
	// Bound waiting for the shared stream as well as all write chunks. A
	// timeout after acquiring the stream can leave writes committed.
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	q, err := b.acquire(ctx)
	if err != nil {
		return err
	}
	defer func() { b.ready <- q }()
	stop := context.AfterFunc(ctx, func() { _ = q.conn.Close() })
	defer stop()
	for start := 0; start < len(data); {
		end := min(start+(16<<10), len(data))
		command := fmt.Sprintf("b64write %#x %d %s", address+uint64(start), end-start, base64.StdEncoding.EncodeToString(data[start:end]))
		line, err := q.exchange(ctx, command)
		if err != nil || line != "OK" {
			_ = q.conn.Close()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				return err
			}
			return fmt.Errorf("invalid qtest memory write response %q", line)
		}
		start = end
	}
	if !stop() {
		_ = q.conn.Close()
		return ctx.Err()
	}
	return nil
}

// workerMemoryRange is the RAM topology of the private 2 GiB x86 worker
// configuration. Do not use it for machines with a different memory layout.
func workerMemoryRange(address uint64, size uint32) bool {
	if size == 0 || size > vfiouser.MaxDMATransfer {
		return false
	}
	n := uint64(size)
	return (address < 0xa0000 && n <= 0xa0000-address) ||
		(address >= 0x100000 && address < 0x80000000 && n <= 0x80000000-address)
}

// serveWorkerMemory serves one private, sequential stream. The request header
// is magic/version (uint32), length (uint32), sequence (uint64), physical
// address (uint64), followed by length bytes, all little endian. The reply is
// magic/version, zero status and the matching sequence. All errors, including
// disconnect and cancellation, invoke stopGuest synchronously before return;
// it must terminate and reap QEMU. No error reply is sent after a possibly
// committed write. The private plugin invokes it only from the independent
// worker; vCPU callbacks must not wait on this service.
func serveWorkerMemory(ctx context.Context, conn net.Conn, write func(context.Context, uint64, []byte) error, stopGuest func(error)) (err error) {
	if ctx == nil || conn == nil || write == nil || stopGuest == nil {
		return unix.EINVAL
	}
	const magic uint32 = 0x314d5550 // "PUM1"
	defer conn.Close()
	defer func() {
		if err != nil {
			stopGuest(err)
		}
	}()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	var last uint64
	var header [24]byte
	for {
		if _, err = io.ReadFull(conn, header[:]); err != nil {
			return fmt.Errorf("worker memory request: %w", err)
		}
		version, size := binary.LittleEndian.Uint32(header[0:4]), binary.LittleEndian.Uint32(header[4:8])
		seq, address := binary.LittleEndian.Uint64(header[8:16]), binary.LittleEndian.Uint64(header[16:24])
		if version != magic || seq == 0 || seq <= last || !workerMemoryRange(address, size) {
			return errors.New("invalid worker memory request")
		}
		data := make([]byte, int(size))
		if _, err = io.ReadFull(conn, data); err != nil {
			return fmt.Errorf("worker memory payload: %w", err)
		}
		if err = write(ctx, address, data); err != nil {
			return fmt.Errorf("worker memory write: %w", err)
		}
		var ack [16]byte
		binary.LittleEndian.PutUint32(ack[0:4], magic)
		binary.LittleEndian.PutUint64(ack[8:16], seq)
		for sent := 0; sent < len(ack); {
			var n int
			n, err = conn.Write(ack[sent:])
			if err != nil {
				return fmt.Errorf("worker memory acknowledgement: %w", err)
			}
			if n == 0 {
				return io.ErrShortWrite
			}
			sent += n
		}
		last = seq
	}
}

type externalQtest struct {
	conn   *net.UnixConn
	reader *bufio.Reader
}

func (q *externalQtest) command(ctx context.Context, text string) error {
	line, err := q.exchange(ctx, text)
	if err != nil {
		return err
	}
	if line != "OK" {
		_ = q.conn.Close()
		return fmt.Errorf("invalid qtest command response %q", line)
	}
	return nil
}

func (q *externalQtest) exchange(ctx context.Context, text string) (response string, resultErr error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	// A canceled or malformed in-flight exchange can leave a late reply.
	// Poison the shared stream before another operation can acquire it.
	stop := context.AfterFunc(ctx, func() { _ = q.conn.Close() })
	defer func() {
		if !stop() && resultErr == nil {
			resultErr = ctx.Err()
			if resultErr == nil {
				resultErr = context.Canceled
			}
		}
		if resultErr != nil {
			_ = q.conn.Close()
		}
	}()
	if err := q.conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return "", err
	}
	if _, err := fmt.Fprintln(q.conn, text); err != nil {
		return "", err
	}
	for i := 0; i < 64; i++ {
		line, err := q.reader.ReadSlice('\n')
		if err != nil {
			return "", err
		}
		if len(line) > 1024 {
			return "", errors.New("oversized qtest response")
		}
		fields := strings.Fields(string(line))
		if len(fields) == 3 && fields[0] == "IRQ" && (fields[1] == "raise" || fields[1] == "lower") {
			continue
		}
		if len(fields) == 0 || fields[0] != "OK" {
			return "", fmt.Errorf("qtest command failed: %s", strings.TrimSpace(string(line)))
		}
		return strings.TrimSpace(string(line)), nil
	}
	return "", errors.New("too many qtest notifications")
}

func (q *externalQtest) read32(ctx context.Context, address uint64) (uint32, error) {
	line, err := q.exchange(ctx, fmt.Sprintf("readl %#x", address))
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(line)
	if len(fields) != 2 {
		_ = q.conn.Close()
		return 0, fmt.Errorf("invalid qtest read response %q", line)
	}
	value, err := strconv.ParseUint(fields[1], 0, 32)
	if err != nil {
		_ = q.conn.Close()
		return 0, fmt.Errorf("invalid qtest read response %q: %w", line, err)
	}
	return uint32(value), nil
}

// verifyQ35MSIXRoute detects changes to a previously programmed diagnostic
// route. The guest can still reconfigure it immediately after this check.
func verifyQ35MSIXRoute(ctx context.Context, q *externalQtest, index, vp uint32, vector uint8) error {
	checks := []struct {
		address, mask, want uint64
	}{
		{0xb00f0000, 0xffffffff, 0xf00d1b36},
		{0xb00f0010, 0xfffffff0, privateMSIXBAR},
		{0xb00f0004, 6, 6},
		{0xb00f0050, 0xc0000000, 0x80000000},
	}
	base := uint64(privateMSIXBAR) + uint64(index)*16
	for i, want := range []uint32{0xfee00000 | vp<<12, 0, uint32(vector), 0} {
		checks = append(checks, struct{ address, mask, want uint64 }{base + uint64(i)*4, 0xffffffff, uint64(want)})
	}
	for _, check := range checks {
		value, err := q.read32(ctx, check.address)
		if err != nil {
			return err
		}
		if uint64(value)&check.mask != check.want {
			return fmt.Errorf("external MSI-X route %d readback at %#x: got %#x, mask %#x, want %#x", index, check.address, value, check.mask, check.want)
		}
	}
	return nil
}

// startExternalMSIBridge creates all listeners before QEMU starts. failure
// cancels the owning runner so a broken interrupt channel cannot be reported
// as an ordinary guest timeout or successful boot. Parent cancellation marks
// the runner as stopping, but the bridge stays alive until Close: QEMU can
// still issue interrupts between cancellation and process exit.
func startExternalMSIBridge(parent context.Context, dir string, failure context.CancelFunc, fixedMSIX, q35, direct bool, reset <-chan struct{}) (*externalMSIBridge, []string, string, error) {
	ctx, cancel := context.WithCancel(context.WithoutCancel(parent))
	b := &externalMSIBridge{cancel: cancel}
	paths := []string{filepath.Join(dir, "msi-device.sock"), filepath.Join(dir, "msi-channel.sock"), filepath.Join(dir, "msi-qtest.sock")}
	var listeners []*net.UnixListener
	for i, path := range paths {
		if direct && i == 0 {
			listeners = append(listeners, nil)
			continue
		}
		network := "unix"
		if i == 1 {
			network = "unixpacket"
		}
		l, err := net.ListenUnix(network, &net.UnixAddr{Name: path, Net: network})
		if err != nil {
			for _, old := range listeners {
				if old != nil {
					old.Close()
				}
			}
			cancel()
			return nil, nil, "", err
		}
		listeners = append(listeners, l)
	}
	var endpoint *vfiouser.InterruptEndpoint
	var err error
	if direct {
		// Qtest writes the MSI directly; no guest-visible PCI device is needed.
	} else if fixedMSIX {
		endpoint, err = vfiouser.NewMSIXInterruptEndpoint(512)
	} else {
		endpoint, err = vfiouser.NewInterruptEndpoint()
	}
	if err != nil {
		for _, l := range listeners {
			if l != nil {
				l.Close()
			}
		}
		cancel()
		return nil, nil, "", err
	}
	b.endpoint = endpoint
	broker := &externalQtestBroker{ready: make(chan *externalQtest, 1)}
	b.broker = broker
	var msixEnabled bool
	var programmed [512]bool
	var routeDeliveries [512]uint64
	dispatch, err := vfiouser.NewInterruptDispatcher(8, func(work context.Context, r vfiouser.InterruptRequest) error {
		leaseCtx, release := context.WithCancel(work)
		defer release()
		stop := context.AfterFunc(ctx, release)
		defer stop()
		q, err := broker.acquire(leaseCtx)
		if err != nil {
			return err
		}
		defer func() { broker.ready <- q }()
		// Fixed PCI slot 1e.0, chosen solely for this diagnostic. qtest
		// commands are serialized by the one dispatcher worker.
		config := func(w [2]uint32) error {
			if q35 {
				// Q35 ECAM bus 0, device 1e, function 0. Unlike CF8/CFC,
				// an ECAM access does not share an address selector with the guest.
				return q.command(ctx, fmt.Sprintf("writel %#x %#x", uint64(0xb00f0000)+uint64(w[0]), w[1]))
			}
			if err := q.command(ctx, fmt.Sprintf("outl 0xcf8 %#x", uint32(0x8000f000)|w[0])); err != nil {
				return err
			}
			if err := q.command(ctx, fmt.Sprintf("outl 0xcfc %#x", w[1])); err != nil {
				return err
			}
			return nil
		}
		if r.VP > 1 || r.Vector < 16 {
			return unix.EINVAL
		}
		if direct {
			if err := q.command(work, fmt.Sprintf("writel %#x %#x", uint32(0xfee00000)|r.VP<<12, r.Vector)); err != nil {
				return err
			}
			b.deliveries.Add(1)
			return nil
		}
		index := r.VP*256 + uint32(r.Vector)
		if fixedMSIX {
			if index >= uint32(len(programmed)) {
				return unix.EINVAL
			}
			if !msixEnabled {
				// This fixed diagnostic BAR remains subject to guest PCI
				// allocation and configuration races.
				if q35 {
					identity, err := q.read32(ctx, 0xb00f0000)
					if err != nil {
						return err
					}
					if identity != 0xf00d1b36 {
						return fmt.Errorf("external MSI PCI readback identity: got %#x, want %#x", identity, uint32(0xf00d1b36))
					}
				}
				for _, w := range [][2]uint32{{0x10, privateMSIXBAR}, {4, 6}, {0x50, 0x80000011}} {
					if err := config(w); err != nil {
						return err
					}
				}
				if q35 {
					for _, check := range []struct{ offset, mask, want uint32 }{
						{0x10, 0xfffffff0, privateMSIXBAR},
						{4, 6, 6}, {0x50, 0xc0000000, 0x80000000},
					} {
						value, err := q.read32(ctx, 0xb00f0000+uint64(check.offset))
						if err != nil {
							return err
						}
						if value&check.mask != check.want {
							return fmt.Errorf("external MSI PCI readback at %#x: got %#x, mask %#x, want %#x", check.offset, value, check.mask, check.want)
						}
					}
				}
				msixEnabled = true
			}
			if !programmed[index] {
				base := uint64(privateMSIXBAR) + uint64(index)*16
				for i, value := range []uint32{0xfee00000 | r.VP<<12, 0, uint32(r.Vector), 0} {
					if err := q.command(ctx, fmt.Sprintf("writel %#x %#x", base+uint64(i)*4, value)); err != nil {
						return err
					}
				}
				if q35 {
					for i, want := range []uint32{0xfee00000 | r.VP<<12, 0, uint32(r.Vector), 0} {
						value, err := q.read32(ctx, base+uint64(i)*4)
						if err != nil {
							return err
						}
						if value != want {
							return fmt.Errorf("external MSI-X route %d word %d: got %#x, want %#x", index, i, value, want)
						}
					}
				}
				programmed[index] = true
				b.routes.Add(1)
			} else if q35 && routeDeliveries[index]%1024 == 0 {
				// Periodic readback bounds how long obvious guest changes can
				// remain undetected; it cannot make PCI configuration atomic.
				if err := verifyQ35MSIXRoute(ctx, q, index, r.VP, r.Vector); err != nil {
					return err
				}
			}
		} else {
			for _, w := range [][2]uint32{{4, 4}, {0x54, 0xfee00000 | r.VP<<12}, {0x58, uint32(r.Vector)}, {0x50, 0x00010005}} {
				if err := config(w); err != nil {
					return err
				}
			}
			b.routes.Add(1)
		}
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		for {
			var err error
			if fixedMSIX {
				err = endpoint.SignalVector(index)
			} else {
				err = endpoint.Signal()
			}
			if err == nil {
				b.deliveries.Add(1)
				if fixedMSIX {
					routeDeliveries[index]++
				}
				return nil
			}
			if !errors.Is(err, unix.ENXIO) {
				return err
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-work.Done():
				return work.Err()
			case <-timer.C:
				return errors.New("external MSI eventfd was not assigned")
			case <-time.After(time.Millisecond):
			}
		}
	})
	if err != nil {
		if endpoint != nil {
			endpoint.Close()
		}
		for _, l := range listeners {
			if l != nil {
				l.Close()
			}
		}
		cancel()
		return nil, nil, "", err
	}
	b.dispatch = dispatch
	report := func(err error) {
		if ctx.Err() != nil || parent.Err() != nil {
			return
		}
		if reset != nil && (err == nil || errors.Is(err, io.EOF) || errors.Is(err, unix.ECONNRESET)) {
			// QEMU may close the interrupt channel just before QMP delivers
			// its reset event. Only suppress the disconnect if that event is
			// actually observed; other bridge failures remain fatal.
			timer := time.NewTimer(2 * time.Second)
			defer timer.Stop()
			select {
			case <-reset:
				return
			case <-ctx.Done():
				return
			case <-parent.Done():
				return
			case <-timer.C:
			}
		}
		if err == nil || errors.Is(err, io.EOF) {
			err = errors.New("external MSI connection closed")
		}
		b.mu.Lock()
		if b.err == nil {
			b.err = err
		}
		b.mu.Unlock()
		failure()
	}
	for i, l := range listeners {
		if l == nil {
			continue
		}
		b.wg.Add(1)
		go func(index int, listener *net.UnixListener) {
			defer b.wg.Done()
			stopListener := context.AfterFunc(ctx, func() { listener.Close() })
			defer stopListener()
			conn, err := listener.AcceptUnix()
			if err != nil {
				report(err)
				return
			}
			defer conn.Close()
			stopConn := context.AfterFunc(ctx, func() { conn.Close() })
			defer stopConn()
			switch index {
			case 0:
				peer, err := vfiouser.NewPeer(conn)
				if err == nil {
					err = endpoint.Serve(ctx, peer)
				}
				report(err)
			case 1:
				report(vfiouser.ServeInterruptChannel(ctx, conn, dispatch))
			case 2:
				broker.ready <- &externalQtest{conn: conn, reader: bufio.NewReader(conn)}
				<-ctx.Done()
			}
		}(i, l)
	}
	if direct {
		return b, []string{"-qtest", "unix:" + paths[2] + ",server=off", "-qtest-log", os.DevNull}, paths[1], nil
	}
	bus := "pci.0"
	if q35 {
		bus = "pcie.0"
	}
	device, err := json.Marshal(map[string]any{"driver": "vfio-user-pci", "bus": bus, "addr": "1e.0", "socket": map[string]string{"type": "unix", "path": paths[0]}})
	if err != nil {
		b.Close()
		return nil, nil, "", err
	}
	return b, []string{"-device", string(device), "-qtest", "unix:" + paths[2] + ",server=off", "-qtest-log", os.DevNull}, paths[1], nil
}

// startWorkerMemory starts only after the runner has committed to calling
// cmd.Run. A failure cancels QEMU and waits for the runner to reap it before
// releasing the request connection or returning from the service.
func (b *externalMSIBridge) startWorkerMemory(ctx context.Context, path string, stop context.CancelFunc, exited, reset <-chan struct{}) error {
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return err
	}
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		defer listener.Close()
		closeListener := context.AfterFunc(ctx, func() { _ = listener.Close() })
		defer closeListener()
		conn, err := listener.AcceptUnix()
		if err != nil {
			if ctx.Err() == nil {
				b.mu.Lock()
				if b.err == nil {
					b.err = fmt.Errorf("worker memory accept: %w", err)
				}
				b.mu.Unlock()
				stop()
				<-exited
			}
			return
		}
		defer conn.Close()
		// Parent cancellation kills QEMU, but closing this channel before the
		// process is reaped could release a worker after an ambiguous write.
		// Keep serving until failure or confirmed exit, then unblock idle I/O.
		serviceCtx, cancelService := context.WithCancel(context.WithoutCancel(ctx))
		defer cancelService()
		go func() {
			select {
			case <-exited:
				cancelService()
			case <-serviceCtx.Done():
			}
		}()
		write := func(ctx context.Context, address uint64, data []byte) error {
			if err := b.broker.writeGuest(ctx, address, data); err != nil {
				return err
			}
			b.memoryWrites.Add(1)
			return nil
		}
		_ = serveWorkerMemory(serviceCtx, conn, write, func(serviceErr error) {
			if ctx.Err() == nil && reset != nil && (errors.Is(serviceErr, io.EOF) || errors.Is(serviceErr, unix.ECONNRESET)) {
				timer := time.NewTimer(2 * time.Second)
				select {
				case <-reset:
					timer.Stop()
					<-exited
					return
				case <-exited:
					timer.Stop()
					return
				case <-ctx.Done():
					timer.Stop()
					<-exited
					return
				case <-timer.C:
				}
			}
			if ctx.Err() == nil {
				select {
				case <-exited:
				default:
					b.mu.Lock()
					if b.err == nil {
						b.err = fmt.Errorf("worker memory channel: %w", serviceErr)
					}
					b.mu.Unlock()
				}
			}
			stop()
			<-exited
		})
	}()
	return nil
}

func (b *externalMSIBridge) Err() error           { b.mu.Lock(); defer b.mu.Unlock(); return b.err }
func (b *externalMSIBridge) Delivered() uint64    { return b.deliveries.Load() }
func (b *externalMSIBridge) Routes() uint64       { return b.routes.Load() }
func (b *externalMSIBridge) MemoryWrites() uint64 { return b.memoryWrites.Load() }
func (b *externalMSIBridge) Close() {
	b.cancel()
	b.dispatch.Close()
	b.wg.Wait()
	if b.endpoint != nil {
		b.endpoint.Close()
	}
}
