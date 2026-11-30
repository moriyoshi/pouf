// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package ebsvfio

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pouf/internal/nitro/nvme"
	"pouf/internal/vfiouser"
)

// serveTestMediatedPCI is a test-only composition of the real vfio-user
// register handler and experimental worker. Its fail-stop reset handling is
// deliberately narrower than a production VM lifecycle.
func serveTestMediatedPCI(ctx context.Context, conn *net.UnixConn, disk *os.File, writer *vfiouser.QTestMemoryWriter, mediated bool, stopVM func(), workerReady chan<- *nvme.RegisterWorker, resets *atomic.Uint64) error {
	peer, err := vfiouser.NewPeer(conn)
	if err != nil {
		return err
	}
	defer peer.Close()
	if err := peer.EnableRequestBackpressure(); err != nil {
		return err
	}
	limits, dmaPeer, err := vfiouser.NegotiateServerWithDMA(ctx, peer)
	if err != nil {
		return err
	}
	if dmaPeer != peer {
		defer dmaPeer.Close()
	}
	space, err := vfiouser.NewDMASpace(ctx, dmaPeer, limits.MaxDataTransfer)
	if err != nil {
		return err
	}
	defer space.Close(context.Background())
	irq, err := vfiouser.NewIRQRelay(2, vectorCount)
	if err != nil {
		return err
	}
	defer irq.Close()
	var memory nvme.GuestMemory = space
	var guard *vfiouser.MediatedDMAGuard
	if mediated {
		guard, err = vfiouser.NewMediatedDMAGuard(space, writer, func(a uint64, _ int) (uint64, error) { return a, nil }, stopVM)
		if err != nil {
			return err
		}
		memory = testMediatedMemory{space, guard}
	}
	diskInfo, err := disk.Stat()
	if err != nil {
		return err
	}
	identity := nvme.Identity{Provider: nvme.GCE, DeviceName: "boot-disk", CapacityBytes: uint64(diskInfo.Size()), BlockSize: 512}
	regs, err := nvme.NewRegistersWithBackendVectors(memory, identity, disk, vectorCount, irq.Signal)
	if err != nil {
		return err
	}
	var lastCC uint64
	worker, err := nvme.NewRegisterWorker(regs, 128, func(off uint32, width int, value uint64) {
		if off == nvme.RegCC && width == 4 {
			if lastCC&1 != 0 && value&1 == 0 {
				irq.ResetPending()
			}
			lastCC = value
		}
	})
	if err != nil {
		return err
	}
	defer worker.Close(context.Background())
	workerReady <- worker
	go func() {
		<-worker.Done()
		if worker.Err() != nil {
			stopVM()
			peer.Close()
		}
	}()
	state := newDevice(space, &testWorkerRegisters{RegisterWorker: worker, onReset: func() { lastCC = 0 }}, irq, identity)
	for {
		m, err := peer.Receive(ctx)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		var reply []byte
		var code uint32
		var fatal error
		if m.Command == 3 && guard != nil {
			reply, err = guard.Unmap(ctx, m)
			if err != nil {
				fatal = err
			}
		} else {
			if m.Command == 13 {
				resets.Add(1)
			}
			reply, code, fatal = state.handle(ctx, m)
		}
		m.CloseFDs()
		if fatal != nil {
			stopVM()
			return fatal
		}
		if m.Flags&0x10 != 0 {
			if code != 0 {
				stopVM()
				return fmt.Errorf("posted vfio-user command %d: errno %d", m.Command, code)
			}
			continue
		}
		if err := peer.Reply(m, reply, nil, code); err != nil {
			return err
		}
	}
}

// TestTCGVFIOUserMediatedNVMeRead runs an original bare-metal ARM64 guest
// that enumerates the real vfio-user PCI endpoint, programs admin and I/O
// queues, and reads a disk sector over NVMe into already-translated code.
// It does not establish Linux or NetBSD driver or reboot compatibility.
func TestTCGVFIOUserMediatedNVMeRead(t *testing.T) {
	qemu := os.Getenv("POUF_TEST_TCG_VFIO_QEMU")
	if qemu == "" {
		t.Skip("set POUF_TEST_TCG_VFIO_QEMU to a vfio-user-capable qemu-system-aarch64")
	}
	as, err := exec.LookPath("aarch64-linux-gnu-as")
	if err != nil {
		t.Fatal(err)
	}
	objcopy, err := exec.LookPath("aarch64-linux-gnu-objcopy")
	if err != nil {
		t.Fatal(err)
	}
	build := t.TempDir()
	obj, bios := filepath.Join(build, "guest.o"), filepath.Join(build, "guest.bin")
	for _, c := range []*exec.Cmd{exec.Command(as, "-o", obj, "testdata/tcg_vfio_nvme_arm64.s"), exec.Command(objcopy, "-O", "binary", obj, bios)} {
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%v: %v: %s", c.Args, err, out)
		}
	}
	for _, mode := range []string{"shared", "mediated"} {
		t.Run(mode, func(t *testing.T) {
			dir, err := os.MkdirTemp("/tmp", "pouf-vpci-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			devicePath, qtestPath, qmpPath, serialPath := filepath.Join(dir, "dev.sock"), filepath.Join(dir, "qt.sock"), filepath.Join(dir, "qmp.sock"), filepath.Join(dir, "serial")
			devListener, err := net.ListenUnix("unix", &net.UnixAddr{Name: devicePath, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer devListener.Close()
			qtListener, err := net.ListenUnix("unix", &net.UnixAddr{Name: qtestPath, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer qtListener.Close()
			disk, err := os.Create(filepath.Join(dir, "disk.raw"))
			if err != nil {
				t.Fatal(err)
			}
			defer disk.Close()
			if err := disk.Truncate(1 << 20); err != nil {
				t.Fatal(err)
			}
			sector := make([]byte, 512)
			copy(sector, []byte{0x40, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6})
			if _, err := disk.WriteAt(sector, 0); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()
			proxyClient, proxyServer := net.Pipe()
			defer proxyServer.Close()
			writer, err := vfiouser.NewQTestMemoryWriter(proxyClient)
			if err != nil {
				t.Fatal(err)
			}
			defer writer.Close()
			proxyDone := make(chan error, 1)
			go func() {
				qt, err := qtListener.AcceptUnix()
				if err != nil {
					proxyDone <- err
					return
				}
				defer qt.Close()
				defer proxyServer.Close()
				go func() { _, _ = io.Copy(qt, proxyServer); _ = qt.Close() }()
				_, err = io.Copy(proxyServer, qt)
				proxyDone <- err
			}()
			devJSON := fmt.Sprintf(`{"driver":"vfio-user-pci","addr":"1.0","socket":{"type":"unix","path":%q}}`, devicePath)
			cmd := exec.CommandContext(ctx, qemu, "-machine", "virt,accel=tcg,memory-backend=ram", "-cpu", "cortex-a57", "-m", "128M", "-object", "memory-backend-memfd,id=ram,size=128M,share=on", "-bios", bios, "-nodefaults", "-display", "none", "-monitor", "none", "-serial", "file:"+serialPath, "-device", devJSON, "-qtest", "unix:"+qtestPath+",server=off", "-qmp", "unix:"+qmpPath+",server=on,wait=off")
			log, err := os.Create(filepath.Join(dir, "qemu.log"))
			if err != nil {
				t.Fatal(err)
			}
			defer log.Close()
			cmd.Stdout, cmd.Stderr = log, log
			exited := make(chan struct{})
			started := make(chan struct{})
			var stopOnce sync.Once
			stopVM := func() { stopOnce.Do(func() { <-started; _ = cmd.Process.Kill(); <-exited }) }
			serverDone := make(chan error, 1)
			workerReady := make(chan *nvme.RegisterWorker, 1)
			var resets atomic.Uint64
			go func() {
				conn, err := devListener.AcceptUnix()
				if err == nil {
					err = serveTestMediatedPCI(ctx, conn, disk, writer, mode == "mediated", stopVM, workerReady, &resets)
				}
				serverDone <- err
			}()
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			go func() { _ = cmd.Wait(); close(exited) }()
			close(started)
			serverSeen := false
			defer func() {
				cancel()
				<-exited
				_ = devListener.Close()
				if !serverSeen {
					select {
					case <-serverDone:
					case <-time.After(5 * time.Second):
						t.Error("NVMe endpoint did not stop after QEMU exited")
					}
				}
			}()
			waitSerial := func(length int) string {
				t.Helper()
				for ctx.Err() == nil {
					b, _ := os.ReadFile(serialPath)
					if len(b) >= length {
						return string(b)
					}
					select {
					case err := <-serverDone:
						serverSeen = true
						t.Fatalf("NVMe endpoint stopped: %v", err)
					case <-exited:
						log.Sync()
						b, _ := os.ReadFile(log.Name())
						t.Fatalf("QEMU exited: %s", b)
					case <-time.After(10 * time.Millisecond):
					}
				}
				log.Sync()
				b, _ := os.ReadFile(log.Name())
				t.Fatalf("guest timed out: %s", b)
				return ""
			}
			result := waitSerial(2)
			if result != "11" && result != "12" {
				t.Fatalf("guest failed: %q", result)
			}
			if mode == "mediated" && result != "12" {
				t.Fatalf("mediated PCI DMA executed stale code: %q", result)
			}
			if mode == "mediated" {
				worker := <-workerReady
				if err := worker.WaitIdle(ctx); err != nil {
					t.Fatal(err)
				}
				before := resets.Load()
				monitor, err := net.DialTimeout("unix", qmpPath, 2*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer monitor.Close()
				_ = monitor.SetDeadline(time.Now().Add(5 * time.Second))
				decoder, encoder := json.NewDecoder(monitor), json.NewEncoder(monitor)
				var greeting map[string]json.RawMessage
				if err := decoder.Decode(&greeting); err != nil || greeting["QMP"] == nil {
					t.Fatalf("QMP greeting: %v %v", greeting, err)
				}
				for _, command := range []string{"qmp_capabilities", "system_reset"} {
					if err := encoder.Encode(map[string]string{"execute": command}); err != nil {
						t.Fatal(err)
					}
					for {
						var response map[string]json.RawMessage
						if err := decoder.Decode(&response); err != nil {
							t.Fatal(err)
						}
						if value := response["error"]; value != nil {
							t.Fatalf("QMP %s: %s", command, value)
						}
						if response["return"] != nil {
							break
						}
					}
				}
				result = waitSerial(4)
				if result != "1212" {
					t.Fatalf("mediated PCI DMA after QEMU reset: %q", result)
				}
				if resets.Load() <= before {
					t.Fatal("QEMU reset did not reach the vfio-user controller")
				}
			}
			t.Logf("%s vfio-user NVMe read: guest serial %q", mode, result)
		})
	}
}
