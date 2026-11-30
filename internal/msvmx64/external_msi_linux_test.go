// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package msvmx64

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pouf/internal/vfiouser"
)

func TestExternalMSIDirectDelivery(t *testing.T) {
	for _, tc := range []struct {
		name, response, command string
		vp, vector              byte
		fails                   bool
	}{
		{"bsp", "OK", "writel 0xfee00000 0x51\n", 0, 0x51, false},
		{"ap", "OK", "writel 0xfee01000 0xf3\n", 1, 0xf3, false},
		{"qtest failure", "FAIL rejected", "writel 0xfee01000 0xf3\n", 1, 0xf3, true},
		{"malformed success", "OK unexpected", "writel 0xfee01000 0xf3\n", 1, 0xf3, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			failed := make(chan struct{}, 1)
			bridge, args, path, err := startExternalMSIBridge(context.Background(), dir, func() { failed <- struct{}{} }, false, false, true, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer bridge.Close()
			if len(args) != 4 || args[0] != "-qtest" || args[2] != "-qtest-log" || args[3] != os.DevNull {
				t.Fatalf("unexpected arguments: %q", args)
			}
			qtest, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: filepath.Join(dir, "msi-qtest.sock"), Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer qtest.Close()
			client, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: path, Net: "unixpacket"})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			packet := make([]byte, 16)
			packet[0], packet[1], packet[2] = 1, tc.vp, tc.vector
			binary.LittleEndian.PutUint64(packet[8:], 1)
			if _, err := client.Write(packet); err != nil {
				t.Fatal(err)
			}
			qtest.SetDeadline(time.Now().Add(3 * time.Second))
			reader := bufio.NewReader(qtest)
			line, err := reader.ReadString('\n')
			if err != nil || line != tc.command {
				t.Fatalf("command %q: %v", line, err)
			}
			if _, err := fmt.Fprintln(qtest, tc.response); err != nil {
				t.Fatal(err)
			}
			if tc.fails {
				select {
				case <-failed:
					if bridge.Err() == nil || bridge.Delivered() != 0 {
						t.Fatal("missing failure")
					}
				case <-time.After(3 * time.Second):
					t.Fatal("failure not reported")
				}
			} else {
				deadline := time.Now().Add(3 * time.Second)
				for bridge.Delivered() == 0 && time.Now().Before(deadline) {
					time.Sleep(time.Millisecond)
				}
				if bridge.Delivered() != 1 || bridge.Routes() != 0 {
					t.Fatal("direct delivery not counted")
				}
				binary.LittleEndian.PutUint64(packet[8:], 2)
				if _, err := client.Write(packet); err != nil {
					t.Fatal(err)
				}
				qtest.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
				if line, err := reader.ReadString('\n'); err == nil {
					t.Fatalf("delivered before acknowledgment: %q", line)
				} else if e, ok := err.(net.Error); !ok || !e.Timeout() {
					t.Fatal(err)
				}
				qtest.SetReadDeadline(time.Now().Add(3 * time.Second))
				packet[0] = 2
				binary.LittleEndian.PutUint64(packet[8:], 1)
				if _, err := client.Write(packet); err != nil {
					t.Fatal(err)
				}
				line, err = reader.ReadString('\n')
				if err != nil || line != tc.command {
					t.Fatalf("second command %q: %v", line, err)
				}
				if _, err := fmt.Fprintln(qtest, "OK"); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestExternalMSIResetDisconnect(t *testing.T) {
	for _, tc := range []struct {
		name             string
		reset, malformed bool
	}{{"reset", true, false}, {"unexpected-eof", false, false}, {"malformed-after-reset", true, true}} {
		t.Run(tc.name, func(t *testing.T) {
			reset := make(chan struct{})
			failed := make(chan struct{}, 1)
			bridge, _, path, err := startExternalMSIBridge(context.Background(), t.TempDir(), func() { failed <- struct{}{} }, false, false, true, reset)
			if err != nil {
				t.Fatal(err)
			}
			defer bridge.Close()
			client, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: path, Net: "unixpacket"})
			if err != nil {
				t.Fatal(err)
			}
			if tc.malformed {
				close(reset)
				if _, err := client.Write([]byte{1}); err != nil {
					t.Fatal(err)
				}
			} else {
				client.Close()
				if tc.reset {
					time.Sleep(50 * time.Millisecond) // QMP can trail the channel EOF.
					close(reset)
				}
			}
			defer client.Close()
			if tc.reset && !tc.malformed {
				select {
				case <-failed:
					t.Fatalf("reset disconnect was reported: %v", bridge.Err())
				case <-time.After(150 * time.Millisecond):
				}
				bridge.Close()
				if err := bridge.Err(); err != nil {
					t.Fatalf("reset disconnect retained an error: %v", err)
				}
			} else {
				select {
				case <-failed:
					if bridge.Err() == nil {
						t.Fatal("interrupt failure was not retained")
					}
				case <-time.After(3 * time.Second):
					t.Fatal("interrupt failure was not reported")
				}
			}
		})
	}
}

func TestExternalMSIQ35UsesECAM(t *testing.T) {
	if privateMSIXBARSize != vfiouser.MSIXInterruptBARSize {
		t.Fatal("reserved MSI-X BAR size does not match endpoint")
	}
	dir := t.TempDir()
	failed := make(chan struct{}, 1)
	bridge, args, packetPath, err := startExternalMSIBridge(context.Background(), dir, func() { failed <- struct{}{} }, true, true, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer bridge.Close()
	if !strings.Contains(args[1], `"bus":"pcie.0"`) {
		t.Fatalf("not on Q35 root bus: %q", args)
	}
	qtest, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: filepath.Join(dir, "msi-qtest.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer qtest.Close()
	client, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: packetPath, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	packet := make([]byte, 16)
	packet[0], packet[2] = 1, 0x51
	binary.LittleEndian.PutUint64(packet[8:], 1)
	if _, err := client.Write(packet); err != nil {
		t.Fatal(err)
	}
	if err := qtest.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(qtest)
	got, err := reader.ReadString('\n')
	if err != nil || got != "readl 0xb00f0000\n" {
		t.Fatalf("PCI identity read: got %q, err=%v", got, err)
	}
	if _, err := fmt.Fprintln(qtest, "OK 0xffffffff"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-failed:
		if err := bridge.Err(); err == nil || !strings.Contains(err.Error(), "external MSI PCI readback") {
			t.Fatalf("expected PCI readback failure, got %v", err)
		}
		if bridge.Delivered() != 0 || bridge.Routes() != 0 {
			t.Fatal("bridge signaled an unverified route")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("incorrect PCI identity did not stop the bridge")
	}
}

func TestVerifyQ35MSIXRoute(t *testing.T) {
	for _, tc := range []struct {
		name      string
		corruptAt int
	}{
		{"unchanged", -1},
		{"bar_moved", 1},
		{"vector_masked", 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "qtest.sock")
			listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			server, err := listener.AcceptUnix()
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			if err := server.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			const index = 0x151
			addresses := []uint64{0xb00f0000, 0xb00f0010, 0xb00f0004, 0xb00f0050,
				privateMSIXBAR + index*16, privateMSIXBAR + index*16 + 4, privateMSIXBAR + index*16 + 8, privateMSIXBAR + index*16 + 12}
			values := []uint32{0xf00d1b36, privateMSIXBAR, 6, 0x80000000, 0xfee01000, 0, 0x51, 0}
			done := make(chan error, 1)
			go func() {
				reader := bufio.NewReader(server)
				for i, address := range addresses {
					line, err := reader.ReadString('\n')
					if err != nil {
						done <- err
						return
					}
					if line != fmt.Sprintf("readl %#x\n", address) {
						done <- fmt.Errorf("unexpected command %q", line)
						return
					}
					value := values[i]
					if i == tc.corruptAt {
						value ^= 0x10
						if i == 7 {
							value = 1
						}
					}
					if _, err := fmt.Fprintf(server, "OK %#x\n", value); err != nil {
						done <- err
						return
					}
					if i == tc.corruptAt {
						break
					}
				}
				done <- nil
			}()
			q := &externalQtest{conn: client, reader: bufio.NewReader(client)}
			err = verifyQ35MSIXRoute(context.Background(), q, index, 1, 0x51)
			if (err != nil) != (tc.corruptAt >= 0) {
				t.Fatalf("verification error: %v", err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestExternalMSIBridgeRejectsMalformedPacket(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	failed := make(chan struct{}, 1)
	bridge, args, path, err := startExternalMSIBridge(ctx, t.TempDir(), func() { failed <- struct{}{} }, false, false, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer bridge.Close()
	if len(args) != 6 || args[4] != "-qtest-log" || args[5] != os.DevNull || path == "" {
		t.Fatalf("missing QEMU bridge arguments: %q %q", args, path)
	}
	conn, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte{1, 0, 0x51}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-failed:
		if bridge.Err() == nil {
			t.Fatal("bridge did not retain the protocol error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("malformed packet did not stop the runner")
	}
}

func TestExternalMSIBridgeRemainsLiveWhileRunnerStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := t.TempDir()
	failed := make(chan struct{}, 1)
	bridge, _, packetPath, err := startExternalMSIBridge(ctx, dir, func() { failed <- struct{}{} }, false, false, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer bridge.Close()
	qtest, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: filepath.Join(dir, "msi-qtest.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer qtest.Close()
	client, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: packetPath, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	cancel() // QEMU has not exited yet.
	packet := make([]byte, 16)
	packet[0], packet[2] = 1, 0x51
	binary.LittleEndian.PutUint64(packet[8:], 1)
	if _, err := client.Write(packet); err != nil {
		t.Fatalf("interrupt channel closed before QEMU exit: %v", err)
	}
	if err := qtest.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(qtest).ReadString('\n')
	if err != nil || line != "outl 0xcf8 0x8000f004\n" {
		t.Fatalf("qtest stopped before QEMU exit: %q, %v", line, err)
	}
	bridge.Close()
	if err := bridge.Err(); err != nil {
		t.Fatalf("normal stop reported a bridge failure: %v", err)
	}
	select {
	case <-failed:
		t.Fatal("normal stop called failure callback")
	default:
	}
}

func TestExternalMSIBridgeCloseInterruptsBlockedQtest(t *testing.T) {
	dir := t.TempDir()
	failed := make(chan struct{}, 1)
	bridge, _, packetPath, err := startExternalMSIBridge(context.Background(), dir, func() { failed <- struct{}{} }, false, false, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	qtest, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: filepath.Join(dir, "msi-qtest.sock"), Net: "unix"})
	if err != nil {
		bridge.Close()
		t.Fatal(err)
	}
	defer qtest.Close()
	client, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: packetPath, Net: "unixpacket"})
	if err != nil {
		bridge.Close()
		t.Fatal(err)
	}
	defer client.Close()
	packet := make([]byte, 16)
	packet[0], packet[2] = 1, 0x51
	binary.LittleEndian.PutUint64(packet[8:], 1)
	if _, err := client.Write(packet); err != nil {
		bridge.Close()
		t.Fatal(err)
	}
	if err := qtest.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		bridge.Close()
		t.Fatal(err)
	}
	if _, err := bufio.NewReader(qtest).ReadString('\n'); err != nil {
		bridge.Close()
		t.Fatalf("qtest request not sent: %v", err)
	}
	// Withhold the qtest reply so Close must interrupt the blocked worker.
	done := make(chan struct{})
	go func() { bridge.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("bridge did not interrupt the blocked qtest request")
	}
	select {
	case <-failed:
		t.Fatal("intentional shutdown reported a bridge failure")
	default:
	}
}

func TestExternalMSIBridgeCloseBeforeConnections(t *testing.T) {
	failed := make(chan struct{}, 1)
	bridge, _, _, err := startExternalMSIBridge(context.Background(), t.TempDir(), func() { failed <- struct{}{} }, false, false, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { bridge.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("bridge did not stop while listeners were waiting")
	}
	select {
	case <-failed:
		t.Fatal("normal shutdown reported a bridge failure")
	default:
	}
}

func TestExternalQtestBrokerSerializesMemoryAndInterrupt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "qtest.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	_ = server.SetDeadline(time.Now().Add(5 * time.Second))
	broker := &externalQtestBroker{ready: make(chan *externalQtest, 1)}
	broker.ready <- &externalQtest{conn: client, reader: bufio.NewReader(client)}
	data := make([]byte, (16<<10)+1)
	done := make(chan error, 1)
	go func() { done <- broker.writeGuest(context.Background(), 0x1000, data) }()
	reader := bufio.NewReader(server)
	first, err := reader.ReadString('\n')
	if err != nil || !strings.HasPrefix(first, "b64write 0x1000 16384 ") {
		t.Fatalf("first write: %q %v", first, err)
	}
	interrupt := make(chan error, 1)
	go func() {
		q, err := broker.acquire(context.Background())
		if err == nil {
			defer func() { broker.ready <- q }()
			err = q.command(context.Background(), "writel 0xfee00000 0x51")
		}
		interrupt <- err
	}()
	if _, err := fmt.Fprintln(server, "IRQ raise 1\nOK"); err != nil {
		t.Fatal(err)
	}
	second, err := reader.ReadString('\n')
	if err != nil || !strings.HasPrefix(second, "b64write 0x5000 1 ") {
		t.Fatalf("second write: %q %v", second, err)
	}
	if _, err := fmt.Fprintln(server, "OK"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	line, err := reader.ReadString('\n')
	if err != nil || line != "writel 0xfee00000 0x51\n" {
		t.Fatalf("interrupt: %q %v", line, err)
	}
	if _, err := fmt.Fprintln(server, "OK"); err != nil {
		t.Fatal(err)
	}
	if err := <-interrupt; err != nil {
		t.Fatal(err)
	}
}

func TestExternalQtestBrokerRejectsAmbiguousMemoryResponse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "qtest.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	broker := &externalQtestBroker{ready: make(chan *externalQtest, 1)}
	broker.ready <- &externalQtest{conn: client, reader: bufio.NewReader(client)}
	go func() { _, _ = bufio.NewReader(server).ReadString('\n'); _, _ = fmt.Fprintln(server, "OK extra") }()
	if err := broker.writeGuest(context.Background(), 0x1000, []byte{1}); err == nil {
		t.Fatal("accepted malformed response")
	}
	q, err := broker.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { broker.ready <- q }()
	if err := q.command(context.Background(), "writel 0 0"); err == nil {
		t.Fatal("reused poisoned connection")
	}
}

func TestExternalQtestBrokerCancelsInFlightWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "qtest.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	_ = server.SetDeadline(time.Now().Add(3 * time.Second))
	broker := &externalQtestBroker{ready: make(chan *externalQtest, 1)}
	broker.ready <- &externalQtest{conn: client, reader: bufio.NewReader(client)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- broker.writeGuest(ctx, 0x1000, []byte{1}) }()
	if _, err := bufio.NewReader(server).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Fatalf("got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("write did not cancel")
	}
	q, err := broker.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { broker.ready <- q }()
	if err := q.command(context.Background(), "writel 0 0"); err == nil {
		t.Fatal("reused canceled connection")
	}
}

func TestExternalQtestBrokerValidatesMemoryRange(t *testing.T) {
	broker := &externalQtestBroker{ready: make(chan *externalQtest, 1)}
	for _, tc := range []struct {
		address uint64
		data    []byte
	}{{0, nil}, {^uint64(0), []byte{1}}, {0, make([]byte, vfiouser.MaxDMATransfer+1)}} {
		if err := broker.writeGuest(context.Background(), tc.address, tc.data); err == nil {
			t.Fatalf("accepted invalid range %#x length %d", tc.address, len(tc.data))
		}
	}
}

// This original real-mode fixture changes behavior when its RAM function is
// patched. It requires QEMU and the firmware paths explicitly supplied by the
// caller; the test does not depend on a downloaded guest image.
func TestExternalQtestBrokerTCGCodeCoherency(t *testing.T) {
	qemu, firmware := os.Getenv("POUF_TEST_TCG_X86_DMA_QEMU"), os.Getenv("POUF_TEST_TCG_X86_DMA_FIRMWARE")
	if qemu == "" || firmware == "" {
		t.Skip("set POUF_TEST_TCG_X86_DMA_QEMU and POUF_TEST_TCG_X86_DMA_FIRMWARE")
	}
	boot := []byte{
		0xfa, 0x31, 0xc0, 0x8e, 0xd8, 0x8e, 0xc0, 0x8e, 0xd0, 0xbc, 0x00, 0x7c, 0xfb,
		0xba, 0xfb, 0x03, 0xb0, 0x80, 0xee, 0xba, 0xf8, 0x03, 0xb0, 0x01, 0xee,
		0xba, 0xf9, 0x03, 0x30, 0xc0, 0xee, 0xba, 0xfb, 0x03, 0xb0, 0x03, 0xee,
		0xba, 0xf9, 0x03, 0x30, 0xc0, 0xee, 0xba, 0xf8, 0x03,
		0x66, 0xc7, 0x06, 0x00, 0x10, 0xb0, 0x31, 0xc3, 0x90,
	}
	call := func() {
		pos := len(boot)
		boot = append(boot, 0xe8, 0, 0)
		binary.LittleEndian.PutUint16(boot[pos+1:], uint16(int32(0x1000)-int32(0x7c00+pos+3)))
	}
	call()
	boot = append(boot, 0xee, 0x80, 0x3e, 0x00, 0x20, 0x00, 0x74, 0xf9, 0x66, 0x31, 0xc0, 0x0f, 0xa2)
	call()
	boot = append(boot, 0xba, 0xf8, 0x03, 0xee, 0xfa, 0xf4, 0xeb, 0xfd)
	boot = append(boot, make([]byte, 510-len(boot))...)
	boot = append(boot, 0x55, 0xaa)
	dir := t.TempDir()
	bootPath, serialPath, socketPath := filepath.Join(dir, "boot.img"), filepath.Join(dir, "serial"), filepath.Join(dir, "qtest.sock")
	if err := os.WriteFile(bootPath, boot, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, qemu, "-machine", "pc,accel=tcg", "-m", "128M", "-bios", firmware, "-drive", "file="+bootPath+",format=raw,if=floppy", "-boot", "a", "-display", "none", "-monitor", "none", "-serial", "file:"+serialPath, "-qtest", "unix:"+socketPath+",server=on,wait=off")
	log, err := os.Create(filepath.Join(dir, "qemu.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	defer func() { cancel(); <-exited }()
	wait := func(n int) string {
		t.Helper()
		for ctx.Err() == nil {
			data, _ := os.ReadFile(serialPath)
			if len(data) >= n {
				return string(data)
			}
			select {
			case <-exited:
				t.Fatal("QEMU exited")
			case <-time.After(10 * time.Millisecond):
			}
		}
		t.Fatal("guest serial timeout")
		return ""
	}
	if got := wait(1); got != "1" {
		t.Fatalf("initial guest output %q", got)
	}
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	broker := &externalQtestBroker{ready: make(chan *externalQtest, 1)}
	broker.ready <- &externalQtest{conn: conn, reader: bufio.NewReader(conn)}
	server, client := net.Pipe()
	serviceDone := make(chan error, 1)
	go func() {
		serviceDone <- serveWorkerMemory(ctx, server, broker.writeGuest, func(error) { cancel(); <-exited })
	}()
	defer func() { _ = client.Close(); <-serviceDone }()
	var sequence uint64
	workerWrite := func(address uint64, data []byte) {
		t.Helper()
		sequence++
		if _, err := client.Write(workerMemoryRequest(sequence, address, data)); err != nil {
			t.Fatal(err)
		}
		var ack [16]byte
		if _, err := io.ReadFull(client, ack[:]); err != nil {
			t.Fatal(err)
		}
		if binary.LittleEndian.Uint32(ack[:]) != 0x314d5550 || binary.LittleEndian.Uint32(ack[4:]) != 0 || binary.LittleEndian.Uint64(ack[8:]) != sequence {
			t.Fatalf("bad acknowledgement %x", ack)
		}
	}
	bulk := make([]byte, (16<<10)+1)
	bulk[len(bulk)-1] = 0x4d
	workerWrite(0x400000, bulk)
	q, err := broker.acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	last, err := q.read32(ctx, 0x404000)
	broker.ready <- q
	if err != nil || byte(last) != 0x4d {
		t.Fatalf("last bulk byte: %#x, %v", last, err)
	}
	workerWrite(0x1000, []byte{0xb0, 0x32, 0xc3, 0x90})
	q, err = broker.acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	value, err := q.read32(ctx, 0x1000)
	broker.ready <- q
	if err != nil || value != 0x90c332b0 {
		t.Fatalf("qtest readback: %#x, %v", value, err)
	}
	workerWrite(0x2000, []byte{1})
	if got := wait(2); got != "12" {
		t.Fatalf("guest executed stale code: %q", got)
	}
}

func TestExternalQtestBrokerCancelWhileWaitingForLease(t *testing.T) {
	broker := &externalQtestBroker{ready: make(chan *externalQtest, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- broker.writeGuest(ctx, 0x1000, []byte{1}) }()
	cancel()
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Fatalf("got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("waiting writer did not cancel")
	}
	// No operation acquired the stream, so the next owner can still use it.
	q := &externalQtest{}
	broker.ready <- q
	acquired, err := broker.acquire(context.Background())
	if err != nil || acquired != q {
		t.Fatalf("lease after cancellation: %v", err)
	}
}

func TestWorkerMemoryRange(t *testing.T) {
	for _, tc := range []struct {
		addr  uint64
		size  uint32
		valid bool
	}{
		{0, 1, true}, {0x9ffff, 1, true}, {0x9ffff, 2, false}, {0xa0000, 1, false},
		{0xfffff, 1, false}, {0x100000, 1, true}, {0x7fffffff, 1, true}, {0x7fffffff, 2, false},
		{0x80000000, 1, false}, {^uint64(0), 2, false}, {0, 0, false}, {0x100000, vfiouser.MaxDMATransfer + 1, false},
	} {
		if got := workerMemoryRange(tc.addr, tc.size); got != tc.valid {
			t.Errorf("%#x/%d: got %v", tc.addr, tc.size, got)
		}
	}
}

func workerMemoryRequest(seq, address uint64, data []byte) []byte {
	b := make([]byte, 24+len(data))
	binary.LittleEndian.PutUint32(b, 0x314d5550)
	binary.LittleEndian.PutUint32(b[4:], uint32(len(data)))
	binary.LittleEndian.PutUint64(b[8:], seq)
	binary.LittleEndian.PutUint64(b[16:], address)
	copy(b[24:], data)
	return b
}

func TestWorkerMemoryServiceAcknowledgesCompletedWrites(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	called := make(chan struct{}, 1)
	allow := make(chan struct{})
	stopped := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		done <- serveWorkerMemory(ctx, server, func(_ context.Context, address uint64, data []byte) error {
			if address != 0x100000 || string(data) != "abc" {
				return fmt.Errorf("unexpected write %#x %q", address, data)
			}
			called <- struct{}{}
			<-allow
			return nil
		}, func(error) { stopped <- struct{}{} })
	}()
	if _, err := client.Write(workerMemoryRequest(1, 0x100000, []byte("abc"))); err != nil {
		t.Fatal(err)
	}
	<-called
	_ = client.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	var ack [16]byte
	if _, err := client.Read(ack[:]); err == nil {
		t.Fatal("acknowledged before write completed")
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	close(allow)
	if _, err := io.ReadFull(client, ack[:]); err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint32(ack[:]) != 0x314d5550 || binary.LittleEndian.Uint32(ack[4:]) != 0 || binary.LittleEndian.Uint64(ack[8:]) != 1 {
		t.Fatalf("bad acknowledgement: %x", ack)
	}
	_ = client.Close()
	if err := <-done; err == nil {
		t.Fatal("disconnect succeeded")
	}
	<-stopped
}

func TestWorkerMemoryServiceStopsBeforeReturningOnFailure(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()
	stopping := make(chan struct{})
	reaped := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- serveWorkerMemory(context.Background(), server, func(context.Context, uint64, []byte) error { return errors.New("ambiguous write") }, func(error) { close(stopping); <-reaped })
	}()
	if _, err := client.Write(workerMemoryRequest(1, 0x100000, []byte{1})); err != nil {
		t.Fatal(err)
	}
	<-stopping
	select {
	case <-done:
		t.Fatal("returned before guest reaped")
	default:
	}
	_ = client.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	var ack [16]byte
	if _, err := client.Read(ack[:]); err == nil {
		t.Fatal("acknowledged failed write")
	}
	close(reaped)
	if err := <-done; err == nil {
		t.Fatal("missing write error")
	}
}

func TestWorkerMemoryServiceRejectsInvalidAndReplayedRequests(t *testing.T) {
	for _, tc := range []struct {
		name    string
		request []byte
	}{
		{"hole", workerMemoryRequest(1, 0xa0000, []byte{1})},
		{"zero sequence", workerMemoryRequest(0, 0x100000, []byte{1})},
		{"bad version", func() []byte { b := workerMemoryRequest(1, 0x100000, []byte{1}); b[0] = 0; return b }()},
		{"oversize", func() []byte {
			b := workerMemoryRequest(1, 0x100000, nil)
			binary.LittleEndian.PutUint32(b[4:], vfiouser.MaxDMATransfer+1)
			return b
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, client := net.Pipe()
			defer client.Close()
			stopped := make(chan struct{}, 1)
			done := make(chan error, 1)
			go func() {
				done <- serveWorkerMemory(context.Background(), server, func(context.Context, uint64, []byte) error { t.Error("invalid write executed"); return nil }, func(error) { stopped <- struct{}{} })
			}()
			go func() { _, _ = client.Write(tc.request) }()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("accepted invalid request")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("invalid request blocked")
			}
			<-stopped
		})
	}
}

func TestWorkerMemoryServiceRejectsReplay(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()
	done := make(chan error, 1)
	stopped := make(chan struct{}, 1)
	calls := 0
	go func() {
		done <- serveWorkerMemory(context.Background(), server, func(context.Context, uint64, []byte) error { calls++; return nil }, func(error) { stopped <- struct{}{} })
	}()
	req := workerMemoryRequest(1, 0x100000, []byte{1})
	if _, err := client.Write(req); err != nil {
		t.Fatal(err)
	}
	var ack [16]byte
	if _, err := io.ReadFull(client, ack[:]); err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = client.Write(req) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("accepted replay")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("replay blocked")
	}
	<-stopped
	if calls != 1 {
		t.Fatalf("performed %d writes", calls)
	}
}

func TestWorkerMemoryBridgeRecognizesGuestReset(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := &externalMSIBridge{broker: &externalQtestBroker{ready: make(chan *externalQtest, 1)}}
	exited, reset := make(chan struct{}), make(chan struct{})
	stopped := make(chan struct{}, 1)
	path := filepath.Join(t.TempDir(), "worker.sock")
	if err := b.startWorkerMemory(ctx, path, func() { stopped <- struct{}{} }, exited, reset); err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	close(reset)
	select {
	case <-stopped:
		t.Fatal("reset canceled guest before exit")
	case <-time.After(50 * time.Millisecond):
	}
	close(exited)
	done := make(chan struct{})
	go func() { b.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("reset bridge did not stop")
	}
	if err := b.Err(); err != nil {
		t.Fatalf("reset reported as failure: %v", err)
	}
	select {
	case <-stopped:
		t.Fatal("reset canceled guest")
	default:
	}
}

func TestWorkerMemoryBridgeStopsOnMalformedRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := &externalMSIBridge{broker: &externalQtestBroker{ready: make(chan *externalQtest, 1)}}
	exited := make(chan struct{})
	stopped := make(chan struct{}, 1)
	path := filepath.Join(t.TempDir(), "worker.sock")
	if err := b.startWorkerMemory(ctx, path, func() { stopped <- struct{}{} }, exited, nil); err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write(make([]byte, 24)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("malformed request did not stop guest")
	}
	if b.Err() == nil {
		t.Fatal("missing bridge error")
	}
	done := make(chan struct{})
	go func() { b.wg.Wait(); close(done) }()
	select {
	case <-done:
		t.Fatal("bridge returned before guest reaped")
	default:
	}
	close(exited)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("bridge did not finish after guest exited")
	}
}

func TestWorkerMemoryBridgeRejectsUnverifiedReset(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := &externalMSIBridge{broker: &externalQtestBroker{ready: make(chan *externalQtest, 1)}}
	exited, reset := make(chan struct{}), make(chan struct{})
	stopped := make(chan struct{}, 1)
	path := filepath.Join(t.TempDir(), "worker.sock")
	if err := b.startWorkerMemory(ctx, path, func() { stopped <- struct{}{} }, exited, reset); err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	select {
	case <-stopped:
	case <-time.After(4 * time.Second):
		t.Fatal("unverified disconnect did not stop guest")
	}
	if b.Err() == nil {
		t.Fatal("unverified disconnect was not recorded")
	}
	close(exited)
	b.wg.Wait()
}

func TestExternalQtestBrokerBoundsLeaseWait(t *testing.T) {
	broker := &externalQtestBroker{ready: make(chan *externalQtest, 1)}
	done := make(chan error, 1)
	go func() { done <- broker.writeGuest(context.Background(), 0x1000, []byte{1}) }()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(7 * time.Second):
		t.Fatal("worker waited indefinitely for qtest lease")
	}
	q := &externalQtest{}
	broker.ready <- q
	acquired, err := broker.acquire(context.Background())
	if err != nil || acquired != q {
		t.Fatalf("lease was damaged: %v", err)
	}
}

// This exercises the actual bridge lifecycle against QEMU, not a running
// VMBus guest. A failed qtest stream must not produce a successful worker ack.
func TestWorkerMemoryBridgeStopsRealQEMUOnTransportFailure(t *testing.T) {
	qemu, firmware := os.Getenv("POUF_TEST_TCG_X86_DMA_QEMU"), os.Getenv("POUF_TEST_TCG_X86_DMA_FIRMWARE")
	if qemu == "" || firmware == "" {
		t.Skip("set POUF_TEST_TCG_X86_DMA_QEMU and POUF_TEST_TCG_X86_DMA_FIRMWARE")
	}
	dir := t.TempDir()
	qtestPath := filepath.Join(dir, "qtest.sock")
	workerPath := filepath.Join(dir, "worker.sock")
	procCtx, kill := context.WithCancel(context.Background())
	defer kill()
	cmd := exec.CommandContext(procCtx, qemu, "-machine", "pc,accel=tcg", "-m", "128M", "-bios", firmware, "-S", "-display", "none", "-monitor", "none", "-serial", "none", "-qtest", "unix:"+qtestPath+",server=on,wait=off", "-qtest-log", os.DevNull)
	log, err := os.Create(filepath.Join(dir, "qemu.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	defer func() { kill(); <-exited }()
	var conn *net.UnixConn
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		conn, err = net.DialUnix("unix", nil, &net.UnixAddr{Name: qtestPath, Net: "unix"})
		if err == nil {
			break
		}
		select {
		case <-exited:
			t.Fatal("QEMU exited before qtest connected")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	// Close locally to model a lost/poisoned qtest stream before a request.
	_ = conn.Close()
	broker := &externalQtestBroker{ready: make(chan *externalQtest, 1)}
	broker.ready <- &externalQtest{conn: conn, reader: bufio.NewReader(conn)}
	bridge := &externalMSIBridge{broker: broker}
	if err := bridge.startWorkerMemory(procCtx, workerPath, kill, exited, nil); err != nil {
		t.Fatal(err)
	}
	defer func() { kill(); <-exited; bridge.wg.Wait() }()
	worker, err := net.Dial("unix", workerPath)
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	_ = worker.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := worker.Write(workerMemoryRequest(1, 0x100000, []byte{1, 2, 3, 4})); err != nil {
		t.Fatal(err)
	}
	var reply [16]byte
	if _, err := io.ReadFull(worker, reply[:]); err == nil {
		t.Fatalf("failed write was acknowledged: %x", reply)
	}
	select {
	case <-exited:
	default:
		t.Fatal("worker connection closed before QEMU was reaped")
	}
	if bridge.Err() == nil {
		t.Fatal("bridge failed without recording an error")
	}
}

func TestWorkerMemoryBridgeKeepsConnectionUntilGuestReaped(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := t.TempDir()
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "qtest.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	qtest, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: filepath.Join(dir, "qtest.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer qtest.Close()
	qpeer, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer qpeer.Close()
	b := &externalMSIBridge{broker: &externalQtestBroker{ready: make(chan *externalQtest, 1)}}
	b.broker.ready <- &externalQtest{conn: qtest, reader: bufio.NewReader(qtest)}
	exited := make(chan struct{})
	path := filepath.Join(dir, "worker.sock")
	if err := b.startWorkerMemory(ctx, path, cancel, exited, nil); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		select {
		case <-exited:
		default:
			close(exited)
		}
		b.wg.Wait()
	}()
	worker, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	if _, err := worker.Write(workerMemoryRequest(1, 0x100000, []byte{1})); err != nil {
		t.Fatal(err)
	}
	_ = qpeer.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := bufio.NewReader(qpeer).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	// A qtest write is now in flight. Parent cancellation must not expose an
	// ambiguous result to the worker while the guest is still alive.
	cancel()
	_ = worker.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	var reply [16]byte
	if _, err := worker.Read(reply[:]); err == nil {
		t.Fatal("unexpected acknowledgement")
	} else if nerr, ok := err.(net.Error); !ok || !nerr.Timeout() {
		t.Fatalf("connection closed before guest reaped: %v", err)
	}
	close(exited)
	_ = worker.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := worker.Read(reply[:]); err == nil {
		t.Fatal("unexpected acknowledgement after exit")
	}
	b.wg.Wait()
}

func TestExternalQtestCanceledCommandPoisonsStream(t *testing.T) {
	path := filepath.Join(t.TempDir(), "qtest.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	_ = server.SetDeadline(time.Now().Add(2 * time.Second))
	q := &externalQtest{conn: client, reader: bufio.NewReader(client)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- q.command(ctx, "writel 0xfee00000 0x51") }()
	if _, err := bufio.NewReader(server).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled command succeeded")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight command did not cancel")
	}
	if err := q.command(context.Background(), "writel 0xfee00000 0x52"); err == nil {
		t.Fatal("reused a canceled qtest stream")
	}
}

func TestExternalQtestMalformedReadPoisonsStream(t *testing.T) {
	path := filepath.Join(t.TempDir(), "qtest.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	_ = server.SetDeadline(time.Now().Add(2 * time.Second))
	go func() { _, _ = bufio.NewReader(server).ReadString('\n'); _, _ = fmt.Fprintln(server, "OK 0x100000000") }()
	q := &externalQtest{conn: client, reader: bufio.NewReader(client)}
	if _, err := q.read32(context.Background(), 0x1000); err == nil {
		t.Fatal("accepted out-of-range read response")
	}
	if err := q.command(context.Background(), "writel 0xfee00000 0x51"); err == nil {
		t.Fatal("reused malformed read stream")
	}
}
