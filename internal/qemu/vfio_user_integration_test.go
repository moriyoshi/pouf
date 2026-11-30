// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package qemu

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"pouf/internal/gce/gvnicvfio"
	"pouf/internal/nitro/ebsvfio"
	"pouf/internal/nitro/ena"
	"pouf/internal/nitro/enavfio"
	"pouf/internal/nitro/nvme"
	"pouf/internal/vfiouser"
)

type vfioTestOutput struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *vfioTestOutput) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := len(p)
	if remaining := 16384 - w.b.Len(); remaining > 0 {
		w.b.Write(p[:min(len(p), remaining)])
	}
	return n, nil
}

func (w *vfioTestOutput) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

type vfioInterrupt interface {
	Configure(vfiouser.Message) error
	Signal(uint32) error
	Close()
}

// This synthetic PCI endpoint optionally exposes the ENA register model to
// exercise transport and DMA. It is not a complete ENA, gVNIC, or VMBus
// device. Protocol layouts follow the public vfio-user specification:
// https://www.qemu.org/docs/master/interop/vfio-user.html.
func serveVFIOEnumeration(ctx context.Context, peer *vfiouser.Peer, spaces chan<- *vfiouser.DMASpace, irqReady chan<- vfioInterrupt, enaRegisters, msixProbe bool, configured chan<- int, pbaReads, tableWrites, maskActions *atomic.Uint64, onBARAccess func(vfiouser.Message)) error {
	limits, dmaPeer, err := vfiouser.NegotiateServerWithDMA(ctx, peer)
	if err != nil {
		return err
	}
	if os.Getenv("POUF_TEST_REQUIRE_VFIO_TWIN") == "1" && dmaPeer == peer {
		_ = peer.Close()
		return fmt.Errorf("client did not negotiate the vfio-user twin socket")
	}
	defer dmaPeer.Close()
	space, err := vfiouser.NewDMASpace(ctx, dmaPeer, limits.MaxDataTransfer)
	if err != nil {
		_ = peer.Close()
		return err
	}
	defer func() { _ = peer.Close(); _ = space.Close(context.Background()) }()
	if spaces != nil {
		spaces <- space
	}
	irqIndex := uint32(1)
	if msixProbe {
		irqIndex = 2
	}
	var irq vfioInterrupt
	if msixProbe {
		irq, err = vfiouser.NewIRQRelay(irqIndex, 1)
	} else {
		irq, err = vfiouser.NewIRQSet(irqIndex, 1)
	}
	if err != nil {
		return err
	}
	defer irq.Close()
	if msixProbe {
		irqReady <- irq
	}
	var registers *enavfio.RegisterRegion
	var nvmeRegisters *nvme.Registers
	if enaRegisters {
		identity := nvme.Identity{VolumeID: "vol-0123456789abcdef0", DeviceName: "sda1", CapacityBytes: 1 << 20, BlockSize: 512}
		disk, err := os.CreateTemp("", "pouf-nvme-fixture-*.raw")
		if err != nil {
			return err
		}
		defer func() { disk.Close(); os.Remove(disk.Name()) }()
		if err := disk.Truncate(int64(identity.CapacityBytes)); err != nil {
			return err
		}
		nvmeRegisters, err = nvme.NewRegistersWithBackend(space, identity, disk, nil)
		if err != nil {
			return err
		}
		registers, err = enavfio.NewRegisterRegion(0, space, [6]byte{2, 0, 0, 0, 0, 1}, nil)
		if err != nil {
			return err
		}
	}
	le := binary.LittleEndian
	config := make([]byte, 256)
	le.PutUint16(config, 0x1b36)
	le.PutUint16(config[2:], 0xf00d)
	config[0x0b] = 2
	if irqReady != nil {
		config[6], config[0x34], config[0x50] = 0x10, 0x50, 5
		if msixProbe {
			config[0x50] = 0x11
			le.PutUint32(config[0x58:], 0x800)
		}
	}
	bar := make([]byte, 0x1000)
	bar[12] = 1
	le.PutUint16(config[0x2c:], 0x1b36)
	le.PutUint16(config[0x2e:], 0xf00d)
	for {
		request, err := peer.Receive(context.Background())
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		err = func() error {
			defer request.CloseFDs()
			body, fds := request.Data, request.FDs
			if len(fds) != 0 && request.Command != 2 && (irqReady == nil || request.Command != 8) {
				return fmt.Errorf("unexpected passed descriptors")
			}
			var reply []byte
			var errno uint32
			switch request.Command {
			case 2:
				if err := space.Map(request); err != nil {
					return fmt.Errorf("DMA map: %w", err)
				}
			case 3:
				var err error
				reply, err = space.Unmap(ctx, request)
				if err != nil {
					return fmt.Errorf("DMA unmap: %w", err)
				}
			case 4:
				if len(body) < 16 {
					return fmt.Errorf("short device info")
				}
				reply = make([]byte, 16)
				le.PutUint32(reply, 16)
				le.PutUint32(reply[4:], 3)
				le.PutUint32(reply[8:], 9)
				le.PutUint32(reply[12:], 5)
			case 5:
				if len(body) < 32 {
					return fmt.Errorf("short region info")
				}
				index := le.Uint32(body[8:])
				reply = make([]byte, 32)
				le.PutUint32(reply, 32)
				le.PutUint32(reply[8:], index)
				if index == 0 && msixProbe {
					le.PutUint32(reply[4:], 3)
					le.PutUint64(reply[16:], uint64(len(bar)))
				}
				if index == 0 && registers != nil {
					le.PutUint32(reply[4:], 3)
					le.PutUint64(reply[16:], 0x4000)
				}
				if index == 1 && nvmeRegisters != nil {
					le.PutUint32(reply[4:], 3)
					le.PutUint64(reply[16:], 0x2000)
				}
				if index == 7 {
					le.PutUint32(reply[4:], 3)
					le.PutUint64(reply[16:], uint64(len(config)))
				}
			case 7:
				if len(body) < 16 {
					return fmt.Errorf("short IRQ info")
				}
				reply = make([]byte, 16)
				le.PutUint32(reply, 16)
				le.PutUint32(reply[8:], le.Uint32(body[8:]))
				if irqReady != nil && le.Uint32(body[8:]) == irqIndex {
					flags := uint32(1)
					if msixProbe && os.Getenv("POUF_TEST_MSIX_MASKABLE") == "1" {
						flags |= 2 // Diagnostic only: observe whether the client sends mask actions.
					}
					le.PutUint32(reply[4:], flags)
					le.PutUint32(reply[12:], 1)
				}
			case 8:
				if irqReady == nil {
					return fmt.Errorf("unexpected IRQ setup")
				}
				if maskActions != nil && len(body) >= 8 && le.Uint32(body[4:])&0x18 != 0 {
					maskActions.Add(1)
				}
				if err := irq.Configure(request); err != nil {
					return fmt.Errorf("IRQ setup: %w", err)
				}
				if configured != nil {
					configured <- len(fds)
				}
				if !msixProbe && len(fds) != 0 {
					irqReady <- irq
				}
			case 9, 10:
				if len(body) < 16 {
					return fmt.Errorf("short region access")
				}
				offset, index, count := le.Uint64(body), le.Uint32(body[8:]), le.Uint32(body[12:])
				if index == 0 && msixProbe {
					if onBARAccess != nil {
						onBARAccess(request)
					}
					if offset > uint64(len(bar)) || uint64(count) > uint64(len(bar))-offset {
						return fmt.Errorf("bad MSI-X BAR access")
					}
					reply = append([]byte(nil), body[:16]...)
					if request.Command == 9 {
						if pbaReads != nil && offset < 0x808 && offset+uint64(count) > 0x800 {
							pbaReads.Add(1)
						}
						reply = append(reply, bar[offset:offset+uint64(count)]...)
						irq.(*vfiouser.IRQRelay).OverlayPending(reply[16:], offset, 0x800)
					} else {
						if uint64(len(body)-16) != uint64(count) {
							return fmt.Errorf("bad MSI-X BAR write")
						}
						if tableWrites != nil && offset < 16 && offset+uint64(count) > 12 {
							tableWrites.Add(1)
						}
						copy(bar[offset:], body[16:])
					}
					break
				}
				if index == 0 && registers != nil {
					var err error
					reply, err = registers.Handle(request)
					if err != nil {
						return fmt.Errorf("ENA register: %w", err)
					}
					break
				}
				if index == 1 && nvmeRegisters != nil {
					if offset > 0xffffffff || (count != 4 && count != 8) {
						return fmt.Errorf("invalid NVMe register access")
					}
					reply = append([]byte(nil), body[:16]...)
					if request.Command == 9 {
						value, err := nvmeRegisters.Read(uint32(offset), int(count))
						if err != nil {
							return fmt.Errorf("NVMe register read: %w", err)
						}
						data := make([]byte, count)
						if count == 4 {
							le.PutUint32(data, uint32(value))
						} else {
							le.PutUint64(data, value)
						}
						reply = append(reply, data...)
					} else {
						if len(body) != 16+int(count) {
							return fmt.Errorf("invalid NVMe register write")
						}
						value := uint64(le.Uint32(body[16:]))
						if count == 8 {
							value = le.Uint64(body[16:])
						}
						if err := nvmeRegisters.Write(uint32(offset), int(count), value); err != nil {
							return fmt.Errorf("NVMe register write: %w", err)
						}
					}
					break
				}
				if index != 7 || offset > uint64(len(config)) || uint64(count) > uint64(len(config))-offset {
					return fmt.Errorf("unsupported region access")
				}
				reply = append([]byte(nil), body[:16]...)
				if request.Command == 9 {
					reply = append(reply, config[offset:offset+uint64(count)]...)
				} else {
					if uint64(len(body)-16) != uint64(count) {
						return fmt.Errorf("invalid region write")
					}
					copy(config[offset:], body[16:])
				}
			case 13:
			default:
				errno = 95
			}
			if request.Flags&0x10 == 0 {
				return peer.Reply(request, reply, nil, errno)
			}
			return nil
		}()
		if err != nil {
			return err
		}
	}
}

func TestTCGVFIOUserPCIDMA(t *testing.T) {
	fixtures := []struct {
		name, binaryPath, firmware, machine string
		ram                                 uint64
	}{
		{"x86_64", os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE"), "q35,accel=tcg", 0x10000},
		{"arm64", os.Getenv("POUF_PLUGIN_QEMU_ARM64"), os.Getenv("POUF_PLUGIN_FIRMWARE_ARM64"), "virt,accel=tcg", 0x40010000},
	}
	configured := false
	for _, fixture := range fixtures {
		if fixture.binaryPath == "" && fixture.firmware == "" {
			continue
		}
		if fixture.binaryPath == "" || fixture.firmware == "" {
			t.Fatalf("%s requires both QEMU and firmware paths", fixture.name)
		}
		configured = true
		t.Run(fixture.name, func(t *testing.T) {
			testTCGVFIOUserPCIEnumeration(t, fixture.binaryPath, fixture.firmware, fixture.machine, fixture.ram, false, false, false, false)
		})
	}
	if !configured {
		t.Skip("set x86 or ARM64 QEMU and firmware paths")
	}
}

// Test the independently implemented EBS endpoint with guest MMIO and DMA.
func TestTCGVFIOUserEBS(t *testing.T) {
	if os.Getenv("POUF_TEST_VFIO_SHARED") != "1" {
		t.Skip("EBS MMIO requires shared DMA memory")
	}
	fixtures := []struct {
		name, binary, firmware, machine string
		ram                             uint64
	}{
		{"x86_64", os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE"), "q35,accel=tcg", 0x10000},
		{"arm64", os.Getenv("POUF_PLUGIN_QEMU_ARM64"), os.Getenv("POUF_PLUGIN_FIRMWARE_ARM64"), "virt,accel=tcg", 0x40010000},
	}
	configured := false
	for _, f := range fixtures {
		if f.binary == "" && f.firmware == "" {
			continue
		}
		if f.binary == "" || f.firmware == "" {
			t.Fatal("QEMU and firmware both required")
		}
		configured = true
		t.Run(f.name, func(t *testing.T) {
			testTCGVFIOUserPCIEnumeration(t, f.binary, f.firmware, f.machine, f.ram, false, false, true, false)
		})
	}
	if !configured {
		t.Skip("set QEMU and firmware paths")
	}
}

func testEBSEndpoint(t *testing.T, command func(string) string, read func(uint64) uint64, ram uint64) {
	t.Helper()
	base := uint64(0x10000000)
	sq, cq, iosq, iocq, buffer := ram+0x10000, ram+0x11000, ram+0x14000, ram+0x15000, ram+0x16000
	write := func(addr uint64, value uint32) { command(fmt.Sprintf("writel %#x %#x", addr, value)) }
	put := func(addr uint64, b []byte) {
		for i := 0; i < len(b); i += 4 {
			v := binary.LittleEndian.Uint32(b[i:])
			if v != 0 {
				write(addr+uint64(i), v)
			}
		}
	}
	reg := func(off uint64, v uint32) { write(base+off, v) }
	wait := func(addr uint64, want uint64) {
		t.Helper()
		end := time.Now().Add(3 * time.Second)
		for time.Now().Before(end) {
			if read(addr+12) == want {
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatalf("EBS completion %#x want %#x", read(addr+12), want)
	}
	reg(nvme.RegAQA, 0x30003)
	reg(nvme.RegASQ, uint32(sq))
	reg(nvme.RegASQ+4, uint32(sq>>32))
	reg(nvme.RegACQ, uint32(cq))
	reg(nvme.RegACQ+4, uint32(cq>>32))
	reg(nvme.RegCC, 0x460001)
	if got := read(base + nvme.RegCSTS); got != 1 {
		t.Fatalf("EBS CSTS=%#x", got)
	}
	create := func(slot uint64, op byte, id uint16, ptr uint64, d11 uint32) {
		c := make([]byte, 64)
		c[0] = op
		binary.LittleEndian.PutUint16(c[2:], id)
		binary.LittleEndian.PutUint64(c[24:], ptr)
		binary.LittleEndian.PutUint32(c[40:], 3<<16|1)
		binary.LittleEndian.PutUint32(c[44:], d11)
		put(sq+slot*64, c)
		reg(nvme.RegAdminSQTail, uint32(slot+1))
		wait(cq+slot*16, 0x10000|uint64(id))
		reg(nvme.RegAdminCQHead, uint32(slot+1))
	}
	create(0, 5, 1, iocq, 1)
	create(1, 1, 2, iosq, 1<<16|1)
	write(buffer, 0x5aa5c33c)
	c := make([]byte, 64)
	c[0] = 1
	binary.LittleEndian.PutUint16(c[2:], 3)
	binary.LittleEndian.PutUint32(c[4:], 1)
	binary.LittleEndian.PutUint64(c[24:], buffer)
	binary.LittleEndian.PutUint64(c[40:], 5)
	put(iosq, c)
	reg(nvme.RegAdminSQTail+8, 1)
	wait(iocq, 0x10003)
	write(buffer, 0)
	c[0] = 2
	binary.LittleEndian.PutUint16(c[2:], 4)
	put(iosq+64, c)
	reg(nvme.RegAdminSQTail+8, 2)
	wait(iocq+16, 0x10004)
	if got := read(buffer); got != 0x5aa5c33c {
		t.Fatalf("EBS disk read %#x", got)
	}
	reg(nvme.RegAdminCQHead+8, 2)
	zero := make([]byte, 64)
	zero[0] = 8
	binary.LittleEndian.PutUint16(zero[2:], 5)
	binary.LittleEndian.PutUint32(zero[4:], 1)
	binary.LittleEndian.PutUint64(zero[40:], 5)
	put(iosq+128, zero)
	reg(nvme.RegAdminSQTail+8, 3)
	wait(iocq+32, 0x10005)
	write(buffer, 0xffffffff)
	binary.LittleEndian.PutUint16(c[2:], 6)
	put(iosq+192, c)
	reg(nvme.RegAdminSQTail+8, 0)
	wait(iocq+48, 0x10006)
	if got := read(buffer); got != 0 {
		t.Fatalf("EBS write zeroes readback %#x", got)
	}
}

// Exercise the reusable control endpoint independently of the synthetic fixture.
func TestTCGVFIOUserENAControl(t *testing.T) {
	fixtures := []struct {
		name, binaryPath, firmware, machine string
		ram                                 uint64
	}{
		{"x86_64", os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE"), "q35,accel=tcg", 0x10000},
		{"arm64", os.Getenv("POUF_PLUGIN_QEMU_ARM64"), os.Getenv("POUF_PLUGIN_FIRMWARE_ARM64"), "virt,accel=tcg", 0x40010000},
	}
	configured := false
	for _, fixture := range fixtures {
		if fixture.binaryPath == "" && fixture.firmware == "" {
			continue
		}
		if fixture.binaryPath == "" || fixture.firmware == "" {
			t.Fatalf("%s requires QEMU and firmware", fixture.name)
		}
		configured = true
		t.Run(fixture.name, func(t *testing.T) {
			testTCGVFIOUserPCIEnumeration(t, fixture.binaryPath, fixture.firmware, fixture.machine, fixture.ram, true, false, false, false)
		})
	}
	if !configured {
		t.Skip("set x86 or ARM64 QEMU and firmware paths")
	}
}

func TestTCGVFIOUserENANetwork(t *testing.T) {
	fixtures := []struct {
		name, binaryPath, firmware, machine string
		ram                                 uint64
	}{
		{"x86_64", os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE"), "q35,accel=tcg", 0x10000},
		{"arm64", os.Getenv("POUF_PLUGIN_QEMU_ARM64"), os.Getenv("POUF_PLUGIN_FIRMWARE_ARM64"), "virt,accel=tcg", 0x40010000},
	}
	configured := false
	for _, fixture := range fixtures {
		if fixture.binaryPath == "" && fixture.firmware == "" {
			continue
		}
		if fixture.binaryPath == "" || fixture.firmware == "" {
			t.Fatalf("%s requires QEMU and firmware", fixture.name)
		}
		configured = true
		t.Run(fixture.name, func(t *testing.T) {
			testTCGVFIOUserPCIEnumeration(t, fixture.binaryPath, fixture.firmware, fixture.machine, fixture.ram, true, true, false, false)
		})
	}
	if !configured {
		t.Skip("set x86 or ARM64 QEMU and firmware paths")
	}
}

// This is a control-only endpoint; packet queues and interrupts are not exposed.
func TestTCGVFIOUserGVNICControl(t *testing.T) {
	if os.Getenv("POUF_TEST_VFIO_SHARED") != "1" {
		t.Skip("gVNIC control requires shared DMA")
	}
	fixtures := []struct {
		name, binary, firmware, machine string
		ram                             uint64
	}{
		{"x86_64", os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE"), "q35,accel=tcg", 0x10000},
		{"arm64", os.Getenv("POUF_PLUGIN_QEMU_ARM64"), os.Getenv("POUF_PLUGIN_FIRMWARE_ARM64"), "virt,accel=tcg", 0x40010000},
	}
	configured := false
	for _, f := range fixtures {
		if f.binary == "" && f.firmware == "" {
			continue
		}
		if f.binary == "" || f.firmware == "" {
			t.Fatal("QEMU and firmware both required")
		}
		configured = true
		t.Run(f.name, func(t *testing.T) {
			testTCGVFIOUserPCIEnumeration(t, f.binary, f.firmware, f.machine, f.ram, false, false, false, true)
		})
	}
	if !configured {
		t.Skip("set QEMU and firmware paths")
	}
}

func testTCGVFIOUserPCIEnumeration(t *testing.T, binaryPath, firmware, machine string, ram uint64, controlServer, networkMode, ebsMode, gveMode bool) {
	t.Helper()
	dir := t.TempDir()
	devicePath, monitorPath, qtestPath := filepath.Join(dir, "vfio.sock"), filepath.Join(dir, "qmp.sock"), filepath.Join(dir, "qtest.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: devicePath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	serverDone := make(chan error, 1)
	spaces := make(chan *vfiouser.DMASpace, 1)
	var ebsDisk *os.File
	if ebsMode {
		ebsDisk, err = os.Create(filepath.Join(dir, "ebs.raw"))
		if err != nil {
			t.Fatal(err)
		}
		defer ebsDisk.Close()
		if err := ebsDisk.Truncate(1 << 20); err != nil {
			t.Fatal(err)
		}
	}
	var networkClient, networkServer net.Conn
	if networkMode {
		networkClient, networkServer = net.Pipe()
		defer networkClient.Close()
		defer networkServer.Close()
		if err := networkClient.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	go func() {
		conn, err := listener.AcceptUnix()
		if err == nil {
			var peer *vfiouser.Peer
			peer, err = vfiouser.NewPeer(conn)
			if err == nil {
				if gveMode {
					err = gvnicvfio.ServeControl(ctx, peer, [6]byte{2, 0, 0, 0, 0, 1})
				} else if ebsMode {
					identity := nvme.Identity{VolumeID: "vol-0123456789abcdef0", DeviceName: "sda1", CapacityBytes: 1 << 20, BlockSize: 512}
					err = ebsvfio.Serve(ctx, peer, ebsDisk, identity)
				} else if networkMode {
					err = enavfio.ServeNetwork(ctx, peer, [6]byte{2, 0, 0, 0, 0, 1}, networkServer, 4)
				} else if controlServer {
					err = enavfio.ServeControl(ctx, peer, [6]byte{2, 0, 0, 0, 0, 1})
				} else {
					err = serveVFIOEnumeration(ctx, peer, spaces, nil, true, false, nil, nil, nil, nil, nil)
				}
			} else {
				_ = conn.Close()
			}
		}
		serverDone <- err
	}()
	device, _ := json.Marshal(map[string]any{"driver": "vfio-user-pci", "socket": map[string]string{"type": "unix", "path": devicePath}})
	args := []string{"-machine", machine, "-nodefaults", "-display", "none", "-S", "-L", firmware,
		"-device", string(device), "-qmp", "unix:" + monitorPath + ",server=on,wait=off", "-qtest", "unix:" + qtestPath + ",server=on,wait=off"}
	if os.Getenv("POUF_TEST_VFIO_SHARED") == "1" {
		args[1] += ",memory-backend=pouf-mem"
		args = append(args, "-m", "128M", "-object", "memory-backend-memfd,id=pouf-mem,size=128M,share=on")
	}
	cmd := exec.CommandContext(ctx, binaryPath, args...)
	output := &vfioTestOutput{}
	cmd.Stdout, cmd.Stderr = output, output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() { cancel(); <-done }()
	var monitor *QMP
	for ctx.Err() == nil {
		monitor, err = OpenQMP(ctx, monitorPath, io.Discard)
		if err == nil {
			break
		}
		select {
		case err := <-done:
			done <- err
			t.Fatalf("QEMU exited during device setup: %v\n%s", err, output.String())
		case <-time.After(20 * time.Millisecond):
		}
	}
	if monitor == nil {
		t.Fatalf("QMP unavailable: %v\n%s", err, output.String())
	}
	defer monitor.Close()
	pci, err := monitor.Execute(ctx, "query-pci")
	if err != nil {
		t.Fatal(err)
	}
	var buses []struct {
		Devices []struct {
			Bus, Slot, Function uint32
			ID                  struct{ Vendor, Device uint16 } `json:"id"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(pci, &buses); err != nil {
		t.Fatal(err)
	}
	found := false
	var deviceBus, deviceSlot, deviceFunction uint32
	deviceVendor, deviceID := uint16(0x1b36), uint16(0xf00d)
	if controlServer {
		deviceVendor, deviceID = 0x1d0f, 0xec20
	}
	if ebsMode {
		deviceVendor, deviceID = 0x1d0f, 0x8061
	}
	if gveMode {
		deviceVendor, deviceID = 0x1ae0, 0x0042
	}
	for _, bus := range buses {
		for _, d := range bus.Devices {
			if d.ID.Vendor == deviceVendor && d.ID.Device == deviceID {
				found = true
				deviceBus, deviceSlot, deviceFunction = d.Bus, d.Slot, d.Function
			}
		}
	}
	if !found {
		t.Fatalf("external PCI fixture not enumerated: %s", pci)
	}
	t.Logf("external PCI location bus=%d slot=%d function=%d", deviceBus, deviceSlot, deviceFunction)
	qtest, err := net.DialTimeout("unix", qtestPath, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer qtest.Close()
	if err := qtest.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(qtest)
	qcommand := func(command string) string {
		t.Helper()
		if _, err := fmt.Fprintln(qtest, command); err != nil {
			t.Fatal(err)
		}
		line, err := reader.ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "OK") {
			t.Fatalf("qtest %q: %q %v", command, line, err)
		}
		return strings.TrimSpace(line)
	}
	if machine == "q35,accel=tcg" {
		address := uint32(0x80000004) | deviceBus<<16 | deviceSlot<<11 | deviceFunction<<8
		qcommand(fmt.Sprintf("outl 0xcf8 %#x", address+12))
		qcommand("outl 0xcfc 0x10000000")
		if !controlServer && !ebsMode && !gveMode {
			qcommand(fmt.Sprintf("outl 0xcf8 %#x", address+16))
			qcommand("outl 0xcfc 0x10008000")
		}
		qcommand(fmt.Sprintf("outl 0xcf8 %#x", address))
		qcommand("outw 0xcfc 0x6")
		checkPCICommand(t, qcommand("inw 0xcfc"))
	} else {
		// The bundled virt machine places its high ECAM window here.
		address := uint64(0x4010000004) + (uint64(deviceBus) << 20) + (uint64(deviceSlot) << 15) + (uint64(deviceFunction) << 12)
		qcommand(fmt.Sprintf("writel %#x 0x10000000", address+12))
		if !controlServer && !ebsMode && !gveMode {
			qcommand(fmt.Sprintf("writel %#x 0x10008000", address+16))
		}
		qcommand(fmt.Sprintf("writew %#x 0x6", address))
		checkPCICommand(t, qcommand(fmt.Sprintf("readw %#x", address)))
	}
	readRegister := func(address uint64) uint64 {
		t.Helper()
		line := qcommand(fmt.Sprintf("readl %#x", address))
		fields := strings.Fields(line)
		if len(fields) != 2 {
			t.Fatalf("invalid register response %q", line)
		}
		value, err := strconv.ParseUint(fields[1], 0, 32)
		if err != nil {
			t.Fatalf("invalid register response %q: %v", line, err)
		}
		return value
	}
	if gveMode {
		// qtest values are little-endian; gVNIC registers and admin data
		// are big-endian. DMA uses the negotiated shared RAM mapping.
		if got := readRegister(0x10000000); got != 0x14000000 {
			t.Fatalf("gVNIC status: %#x", got)
		}
		sq, desc := ram+0x10000, ram+0x12000
		var command [64]byte
		binary.BigEndian.PutUint32(command[:], 1)
		binary.BigEndian.PutUint64(command[8:], desc)
		binary.BigEndian.PutUint32(command[16:], 1)
		binary.BigEndian.PutUint32(command[20:], 40)
		for i := 0; i < len(command); i += 4 {
			qcommand(fmt.Sprintf("writel %#x %#x", sq+uint64(i), binary.LittleEndian.Uint32(command[i:])))
		}
		qcommand(fmt.Sprintf("writel 0x10000010 %#x", bits.ReverseBytes32(uint32(sq/4096))))
		qcommand("writel 0x10000014 0x01000000")
		var status uint64
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			status = readRegister(sq + 4)
			if status != 0 {
				break
			}
			time.Sleep(time.Millisecond)
		}
		if status != 0x01000000 {
			t.Fatalf("gVNIC admin status: %#x", status)
		}
		if got := readRegister(desc + 24); got != 2 {
			t.Fatalf("gVNIC MAC prefix: %#x", got)
		}
		if got := readRegister(desc + 28); got != 0x100 {
			t.Fatalf("gVNIC MAC suffix: %#x", got)
		}
		if _, err := monitor.Execute(ctx, "quit"); err != nil {
			t.Fatal(err)
		}
		if err := <-serverDone; err != nil {
			t.Fatalf("gVNIC endpoint: %v", err)
		}
		return
	}
	if ebsMode {
		testEBSEndpoint(t, qcommand, readRegister, ram)
		if _, err := monitor.Execute(ctx, "quit"); err != nil {
			t.Fatal(err)
		}
		if err := <-serverDone; err != nil {
			t.Fatalf("EBS endpoint: %v", err)
		}
		return
	}
	if got := readRegister(0x10000000); got != 0x100 {
		t.Fatalf("ENA version through BAR: %#x", got)
	}
	qcommand("writel 0x10000010 0x12345000")
	if got := readRegister(0x10000010); got != 0x12345000 {
		t.Fatalf("ENA register readback through BAR: %#x", got)
	}
	// A readless register request makes the ENA model initiate DMA while
	// QEMU is servicing the MMIO write, then publishes a request ID last.
	response := ram + 0x100
	qcommand(fmt.Sprintf("writel 0x10000060 %#x", uint32(response)))
	qcommand(fmt.Sprintf("writel 0x10000064 %#x", uint32(response>>32)))
	qcommand("writel 0x1000005c 0x1234")
	var responseHeader uint64
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		responseHeader = readRegister(response)
		if responseHeader == 0x1234 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if responseHeader != 0x1234 {
		t.Fatalf("ENA DMA response header: %#x", responseHeader)
	}
	if got := readRegister(response + 4); got != 0x100 {
		t.Fatalf("ENA DMA response value: %#x", got)
	}
	// Submit GET_FEATURE(device attributes) to a two-entry admin queue.
	// The device must fetch the descriptor via DMA and publish its completion
	// phase after writing the response fields.
	sq, cq := ram+0x1000, ram+0x2000
	qcommand(fmt.Sprintf("writel %#x 0x01080017", sq)) // phase=1, opcode=8, id=23
	qcommand(fmt.Sprintf("writeb %#x 1", sq+17))       // device attributes
	qcommand(fmt.Sprintf("writel 0x10000010 %#x", uint32(sq)))
	qcommand(fmt.Sprintf("writel 0x10000014 %#x", uint32(sq>>32)))
	qcommand("writel 0x10000018 0x00400002")
	qcommand(fmt.Sprintf("writel 0x10000020 %#x", uint32(cq)))
	qcommand(fmt.Sprintf("writel 0x10000024 %#x", uint32(cq>>32)))
	qcommand("writel 0x10000028 0x00400002")
	qcommand("writel 0x1000002c 1")
	deadline = time.Now().Add(3 * time.Second)
	var completion uint64
	for time.Now().Before(deadline) {
		completion = readRegister(cq)
		if completion>>24&1 != 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if completion != 0x01000017 {
		t.Fatalf("ENA admin completion id/status/phase: %#x", completion)
	}
	if got := readRegister(cq + 24); got != 48 {
		t.Fatalf("ENA device DMA address width: %#x", got)
	}
	if got := readRegister(cq + 32); got != 2 {
		t.Fatalf("ENA device MAC prefix: %#x", got)
	}
	if got := readRegister(cq + 36); got != 0x100 {
		t.Fatalf("ENA device MAC suffix: %#x", got)
	}
	if got := readRegister(cq + 40); got != ena.MaxMTU {
		t.Fatalf("ENA device MTU: %#x", got)
	}
	if networkMode {
		testENAQueuesOverVFIO(t, qcommand, readRegister, networkClient, ram)
	}
	if !controlServer {
		space := <-spaces
		if os.Getenv("POUF_TEST_VFIO_SHARED") == "1" && !space.IsShared(ram) {
			t.Fatal("QEMU guest RAM was not mapped through a shared descriptor")
		}
		pattern := []byte("pouf-vfio-dma")
		if err := space.WriteGuest(ram, pattern); err != nil {
			t.Fatalf("DMA write: %v", err)
		}
		guestRead := qcommand(fmt.Sprintf("readb %#x", ram))
		fields := strings.Fields(guestRead)
		if len(fields) != 2 {
			t.Fatalf("invalid guest memory readback %q", guestRead)
		}
		guestByte, err := strconv.ParseUint(fields[1], 0, 8)
		if err != nil || byte(guestByte) != pattern[0] {
			t.Fatalf("DMA write absent from guest RAM: %q %v", guestRead, err)
		}
		qcommand(fmt.Sprintf("writeb %#x 0x5a", ram+3))
		pattern[3] = 0x5a
		read := make([]byte, len(pattern))
		if err := space.ReadGuest(ram, read); err != nil || !bytes.Equal(read, pattern) {
			t.Fatalf("DMA read: %x %v", read, err)
		}
		// Exercise the independent NVMe PRP path against this guest's DMA
		// mappings, including a list and an unaligned first page.
		list := make([]byte, 16)
		binary.LittleEndian.PutUint64(list, ram+0xc000)
		binary.LittleEndian.PutUint64(list[8:], ram+0xd000)
		if err := space.WriteGuest(ram+0x9000, list); err != nil {
			t.Fatalf("PRP list: %v", err)
		}
		payload := bytes.Repeat([]byte{0xa7}, 4112)
		if err := nvme.WritePRP(space, 4096, ram+0xaff8, ram+0x9000, payload); err != nil {
			t.Fatalf("PRP write: %v", err)
		}
		if got := qcommand(fmt.Sprintf("readb %#x", ram+0xd000)); !strings.HasSuffix(got, "a7") {
			t.Fatalf("guest PRP tail: %q", got)
		}
		gathered, err := nvme.ReadPRP(space, 4096, ram+0xaff8, ram+0x9000, uint64(len(payload)))
		if err != nil || !bytes.Equal(gathered, payload) {
			t.Fatalf("PRP read: %v", err)
		}
		// Submit an NVMe Identify Controller command through the independent
		// admin queue and inspect its data and completion from the guest side.
		adminSQ, adminCQ, identify := ram+0x10000, ram+0x11000, ram+0x12000
		command := make([]byte, 64)
		command[0], command[40] = 6, 1
		binary.LittleEndian.PutUint16(command[2:], 0x42)
		binary.LittleEndian.PutUint64(command[24:], identify)
		if err := space.WriteGuest(adminSQ, command); err != nil {
			t.Fatalf("NVMe submission: %v", err)
		}
		// MMIO callbacks use shared guest memory; the message-based transport
		// drives the same registers from the host to avoid a one-socket deadlock.
		shared := os.Getenv("POUF_TEST_VFIO_SHARED") == "1"
		var regs *nvme.Registers
		if !shared {
			disk, err := os.Create(filepath.Join(t.TempDir(), "nvme.raw"))
			if err != nil {
				t.Fatal(err)
			}
			defer disk.Close()
			if err := disk.Truncate(1 << 20); err != nil {
				t.Fatal(err)
			}
			identity := nvme.Identity{VolumeID: "vol-0123456789abcdef0", DeviceName: "sda1", CapacityBytes: 1 << 20, BlockSize: 512}
			regs, err = nvme.NewRegistersWithBackend(space, identity, disk, nil)
			if err != nil {
				t.Fatal(err)
			}
		}
		writeNVMe := func(offset uint32, value uint32) {
			t.Helper()
			if shared {
				qcommand(fmt.Sprintf("writel %#x %#x", 0x10008000+uint64(offset), value))
			} else if err := regs.Write(offset, 4, uint64(value)); err != nil {
				t.Fatalf("NVMe register %#x: %v", offset, err)
			}
		}
		writeNVMe(nvme.RegAQA, 0x30003)
		writeNVMe(nvme.RegASQ, uint32(adminSQ))
		writeNVMe(nvme.RegASQ+4, uint32(adminSQ>>32))
		writeNVMe(nvme.RegACQ, uint32(adminCQ))
		writeNVMe(nvme.RegACQ+4, uint32(adminCQ>>32))
		writeNVMe(nvme.RegCC, 0x460001)
		writeNVMe(nvme.RegAdminSQTail, 1)
		waitCompletion := func(address uint64, expected uint64) {
			t.Helper()
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				if got := readRegister(address + 12); got == expected {
					return
				}
				time.Sleep(time.Millisecond)
			}
			t.Fatalf("NVMe completion at %#x: %#x, want %#x", address, readRegister(address+12), expected)
		}
		waitCompletion(adminCQ, 0x10042)
		if got := qcommand(fmt.Sprintf("readl %#x", identify)); !strings.HasSuffix(got, "1d0f1d0f") {
			t.Fatalf("NVMe identify vendor: %q", got)
		}
		writeNVMe(nvme.RegAdminCQHead, 1)
		ioSQ, ioCQ, ioBuffer := ram+0x14000, ram+0x15000, ram+0x16000
		adminCreate := func(slot uint64, op byte, id uint16, base uint64, d11 uint32) {
			t.Helper()
			c := make([]byte, 64)
			c[0] = op
			binary.LittleEndian.PutUint16(c[2:], id)
			binary.LittleEndian.PutUint64(c[24:], base)
			binary.LittleEndian.PutUint32(c[40:], 3<<16|1)
			binary.LittleEndian.PutUint32(c[44:], d11)
			if err := space.WriteGuest(adminSQ+slot*64, c); err != nil {
				t.Fatal(err)
			}
			writeNVMe(nvme.RegAdminSQTail, uint32(slot+1))
			waitCompletion(adminCQ+slot*16, 0x10000|uint64(id))
			writeNVMe(nvme.RegAdminCQHead, uint32(slot+1))
		}
		adminCreate(1, 5, 0x43, ioCQ, 1)
		adminCreate(2, 1, 0x44, ioSQ, 1<<16|1)
		ioPayload := bytes.Repeat([]byte{0xa5}, 512)
		if err := space.WriteGuest(ioBuffer, ioPayload); err != nil {
			t.Fatal(err)
		}
		ioCommand := make([]byte, 64)
		ioCommand[0] = 1
		binary.LittleEndian.PutUint16(ioCommand[2:], 0x45)
		binary.LittleEndian.PutUint32(ioCommand[4:], 1)
		binary.LittleEndian.PutUint64(ioCommand[24:], ioBuffer)
		binary.LittleEndian.PutUint64(ioCommand[40:], 7)
		if err := space.WriteGuest(ioSQ, ioCommand); err != nil {
			t.Fatal(err)
		}
		writeNVMe(nvme.RegAdminSQTail+8, 1)
		waitCompletion(ioCQ, 0x10045)
		if err := space.WriteGuest(ioBuffer, make([]byte, 512)); err != nil {
			t.Fatal(err)
		}
		ioCommand[0] = 2
		binary.LittleEndian.PutUint16(ioCommand[2:], 0x46)
		if err := space.WriteGuest(ioSQ+64, ioCommand); err != nil {
			t.Fatal(err)
		}
		writeNVMe(nvme.RegAdminSQTail+8, 2)
		waitCompletion(ioCQ+16, 0x10046)
		if got := readRegister(ioBuffer); got != 0xa5a5a5a5 {
			t.Fatalf("NVMe read data: %#x", got)
		}

	}
	if _, err := monitor.Execute(ctx, "quit"); err != nil {
		t.Fatal(err)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("vfio-user fixture: %v", err)
	}
}

// testENAQueuesOverVFIO configures two transmit/receive queue pairs using
// guest memory and verifies packets across the isolated-network stream format.
func testENAQueuesOverVFIO(t *testing.T, command func(string) string, read func(uint64) uint64, conn net.Conn, ram uint64) {
	t.Helper()
	sq, cq := ram+0x1000, ram+0x2000
	writeBytes := func(address uint64, data []byte) {
		t.Helper()
		for i, b := range data {
			command(fmt.Sprintf("writeb %#x %#x", address+uint64(i), b))
		}
	}
	runAdmin := func(seq uint16, request []byte) {
		t.Helper()
		idx := uint64(seq % 2)
		phase := byte(1 - (seq/2)%2)
		request[3] = phase
		writeBytes(sq+idx*64, request)
		command(fmt.Sprintf("writel 0x1000002c %#x", seq+1))
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			v := read(cq + idx*64)
			if byte(v>>24)&1 == phase && uint16(v) == seq+1 {
				if byte(v>>16) != 0 {
					t.Fatalf("admin command %d status %#x", seq, v)
				}
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatalf("admin command %d timed out", seq)
	}
	createCQ := func(id uint16, address uint64, words byte) []byte {
		b := make([]byte, 64)
		binary.LittleEndian.PutUint16(b, id)
		b[2], b[5], b[6] = 3, words, 2
		binary.LittleEndian.PutUint32(b[12:], uint32(address))
		binary.LittleEndian.PutUint16(b[16:], uint16(address>>32))
		return b
	}
	createSQ := func(id uint16, address uint64, direction byte, completion uint16) []byte {
		b := make([]byte, 64)
		binary.LittleEndian.PutUint16(b, id)
		b[2], b[4], b[6], b[7] = 1, direction, 1, 1
		binary.LittleEndian.PutUint16(b[8:], completion)
		binary.LittleEndian.PutUint16(b[10:], 2)
		binary.LittleEndian.PutUint32(b[12:], uint32(address))
		binary.LittleEndian.PutUint16(b[16:], uint16(address>>32))
		return b
	}
	txCQ, txSQ, rxCQ, rxSQ, txBuf, rxBuf := ram+0x3000, ram+0x4000, ram+0x5000, ram+0x6000, ram+0x7000, ram+0x8000
	runAdmin(1, createCQ(2, txCQ, 2))
	runAdmin(2, createSQ(3, txSQ, 0x20, 0))
	runAdmin(3, createCQ(4, rxCQ, 4))
	runAdmin(4, createSQ(5, rxSQ, 0x40, 1))
	frame := make([]byte, 64)
	for i := range frame {
		frame[i] = byte(i + 1)
	}
	writeBytes(txBuf, frame)
	tx := make([]byte, 16)
	binary.LittleEndian.PutUint32(tx, uint32(len(frame))|1<<24|1<<26|1<<27|1<<28)
	binary.LittleEndian.PutUint32(tx[4:], 19<<22)
	binary.LittleEndian.PutUint32(tx[8:], uint32(txBuf))
	binary.LittleEndian.PutUint32(tx[12:], uint32(txBuf>>32))
	writeBytes(txSQ, tx)
	command("writel 0x10001000 1")
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		t.Fatalf("TX header: %v", err)
	}
	if binary.BigEndian.Uint32(header[:]) != uint32(len(frame)) {
		t.Fatalf("TX length: %x", header)
	}
	got := make([]byte, len(frame))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, frame) {
		t.Fatalf("TX packet: %x %v", got, err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && read(txCQ)>>24&1 == 0 {
		time.Sleep(time.Millisecond)
	}
	if got := read(txCQ); uint16(got) != 19 || got>>24&1 == 0 {
		t.Fatalf("TX completion: %#x", got)
	}
	rx := make([]byte, 16)
	binary.LittleEndian.PutUint16(rx, 128)
	rx[3] = 0x1d
	binary.LittleEndian.PutUint16(rx[4:], 27)
	binary.LittleEndian.PutUint32(rx[8:], uint32(rxBuf))
	binary.LittleEndian.PutUint16(rx[12:], uint16(rxBuf>>32))
	writeBytes(rxSQ, rx)
	command("writel 0x10001004 1")
	_ = read(0x10000000) // Barrier for the posted receive doorbell.
	binary.BigEndian.PutUint32(header[:], uint32(len(frame)))
	if _, err := conn.Write(header[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(frame); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && read(rxCQ)>>24&1 == 0 {
		time.Sleep(time.Millisecond)
	}
	if got := read(rxCQ); got>>24&1 == 0 {
		t.Fatalf("RX completion: %#x", got)
	}
	for i, want := range frame {
		fields := strings.Fields(command(fmt.Sprintf("readb %#x", rxBuf+uint64(i))))
		if len(fields) != 2 {
			t.Fatalf("RX byte response: %v", fields)
		}
		v, err := strconv.ParseUint(fields[1], 0, 8)
		if err != nil || byte(v) != want {
			t.Fatalf("RX byte %d: %v %v", i, fields, err)
		}
	}
}

func checkPCICommand(t *testing.T, line string) {
	t.Helper()
	fields := strings.Fields(line)
	if len(fields) != 2 {
		t.Fatalf("invalid PCI command readback %q", line)
	}
	value, err := strconv.ParseUint(fields[1], 0, 16)
	if err != nil || value&4 == 0 {
		t.Fatalf("PCI bus mastering was not enabled: %q %v", line, err)
	}
}

// This control uses a synthetic real-mode guest. A PCI MSI from the external
// endpoint must wake its halted BSP; it does not implement Hyper-V SINTs.
func TestTCGVFIOUserMSIWakesHaltedBSP(t *testing.T) {
	testTCGVFIOUserInterrupt(t, false, false, false, false, false, false)
}
func TestTCGVFIOUserMSIXWakesHaltedBSP(t *testing.T) {
	testTCGVFIOUserInterrupt(t, true, false, false, false, false, false)
}
func TestTCGVFIOUserMSIXRemaskWakesHaltedBSP(t *testing.T) {
	testTCGVFIOUserInterrupt(t, true, false, false, false, false, true)
}
func TestTCGVFIOUserMSIXMaskableDiagnostic(t *testing.T) {
	t.Setenv("POUF_TEST_MSIX_MASKABLE", "1")
	testTCGVFIOUserInterrupt(t, true, false, false, false, false, true)
}
func TestTCGVFIOUserENAAdminMSIX(t *testing.T) {
	testTCGVFIOUserInterrupt(t, true, true, false, false, false, false)
}

// Exercise reprogramming a live MSI route between two distinct vectors. This
// is a transport control for a possible externally scheduled SynIC bridge;
// the synthetic guest is not running VMBus or acknowledging AutoEOI.
func TestTCGVFIOUserMSIReprogrammedVector(t *testing.T) {
	testTCGVFIOUserInterrupt(t, false, false, true, false, false, false)
}

func TestTCGVFIOUserIndependentMSIXVectors(t *testing.T) {
	testTCGVFIOUserInterrupt(t, false, false, false, true, false, false)
}

// Check fixed MSI-X routing through Q35 ECAM, independent of VMBus.
func TestTCGVFIOUserQ35ECAMMSIX(t *testing.T) {
	t.Setenv("POUF_TEST_VFIO_Q35", "1")
	testTCGVFIOUserInterrupt(t, false, false, false, true, false, false)
}

func TestTCGVFIOUserQ35ECAMMSIXWakesAP(t *testing.T) {
	t.Setenv("POUF_TEST_VFIO_Q35", "1")
	testTCGVFIOUserInterrupt(t, false, false, false, true, true, false)
}

func TestTCGVFIOUserQ35ExpanderMSIX(t *testing.T) {
	t.Setenv("POUF_TEST_VFIO_Q35", "1")
	t.Setenv("POUF_TEST_VFIO_EXPANDER", "1")
	testTCGVFIOUserInterrupt(t, false, false, false, true, false, false)
}

func TestTCGVFIOUserQ35ExpanderMSIXWakesAP(t *testing.T) {
	t.Setenv("POUF_TEST_VFIO_Q35", "1")
	t.Setenv("POUF_TEST_VFIO_EXPANDER", "1")
	testTCGVFIOUserInterrupt(t, false, false, false, true, true, false)
}

func TestTCGVFIOUserMSIXWakesHaltedAP(t *testing.T) {
	testTCGVFIOUserInterrupt(t, false, false, false, true, true, false)
}

func testTCGVFIOUserInterrupt(t *testing.T, msixProbe, enaServer, reprogram, fixedMSIX, targetAP, remask bool) {
	t.Helper()
	binaryPath, firmware := os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE")
	if binaryPath == "" || firmware == "" {
		t.Skip("set POUF_PLUGIN_QEMU and POUF_PLUGIN_FIRMWARE")
	}
	dir := t.TempDir()
	devicePath, monitorPath, qtestPath := filepath.Join(dir, "vfio.sock"), filepath.Join(dir, "qmp.sock"), filepath.Join(dir, "qtest.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: devicePath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	serverDone := make(chan error, 1)
	irqReady := make(chan vfioInterrupt, 2)
	configured := make(chan int, 32)
	var pbaReads atomic.Uint64
	var tableWrites atomic.Uint64
	var maskActions atomic.Uint64
	var bridge *vfiouser.InterruptEndpoint
	if reprogram || fixedMSIX {
		if fixedMSIX {
			bridge, err = vfiouser.NewMSIXInterruptEndpoint(512)
		} else {
			bridge, err = vfiouser.NewInterruptEndpoint()
		}
		if err != nil {
			t.Fatal(err)
		}
		defer bridge.Close()
	}
	go func() {
		conn, err := listener.AcceptUnix()
		if err == nil {
			var peer *vfiouser.Peer
			peer, err = vfiouser.NewPeer(conn)
			if err == nil {
				if reprogram || fixedMSIX {
					err = bridge.Serve(ctx, peer)
				} else if enaServer {
					err = enavfio.ServeInterruptControl(ctx, peer, [6]byte{2, 0, 0, 0, 0, 1})
				} else {
					err = serveVFIOEnumeration(ctx, peer, nil, irqReady, false, msixProbe, configured, &pbaReads, &tableWrites, &maskActions, nil)
				}
			} else {
				_ = conn.Close()
			}
		}
		serverDone <- err
	}()
	deviceOptions := map[string]any{"driver": "vfio-user-pci", "socket": map[string]string{"type": "unix", "path": devicePath}}
	q35 := os.Getenv("POUF_TEST_VFIO_Q35") == "1"
	expander := os.Getenv("POUF_TEST_VFIO_EXPANDER") == "1"
	if q35 {
		deviceOptions["bus"], deviceOptions["addr"] = "pcie.0", "1e.0"
	}
	if expander {
		if !q35 {
			t.Fatal("expander control requires Q35")
		}
		deviceOptions["bus"], deviceOptions["addr"] = "pouf-port", "0.0"
	}
	device, _ := json.Marshal(deviceOptions)
	floppy := "testdata/tcg_plugin_smp_bsp_irq_probe.bin"
	if targetAP {
		// Project-authored AP-halt guest from TestTCGPluginIdleVCPUInterrupt.
		const code = "fafc31c08ed88ec08ed0bc007bb0ffe621e6a1c7064401a37cc70646010000c606000500c606010500beb87cbf0090b93200f3a466b8ff01000066bff000e0fe6766890766bf1003e0fe66b8000000016766890766bf0003e0fe66b800c5000067668907e8310066b80085000067668907e8240066b80906000067668907e8170066b80906000067668907803e00050175f90f1f465aebfa66b900000200f390e2fcc3fe060105803e0105027401cfbaf400b02deef4ebfdfa31c08ed88ec08ed0bc007866b8ff01000066bff000e0fe676689076631c066bf8000e0fe67668907fbc606000501f4ebfd"
		program, decodeErr := hex.DecodeString(code)
		if decodeErr != nil || len(program) > 510 {
			t.Fatalf("invalid AP guest: %v", decodeErr)
		}
		boot := make([]byte, 512)
		copy(boot, program)
		boot[510], boot[511] = 0x55, 0xaa
		floppy = filepath.Join(dir, "ap.raw")
		if err := os.WriteFile(floppy, boot, 0600); err != nil {
			t.Fatal(err)
		}
	}
	machine := "pc,accel=tcg"
	if q35 {
		machine = "q35,accel=tcg"
	}
	args := []string{"-machine", machine, "-smp", "2", "-m", "64", "-L", firmware,
		"-nodefaults", "-display", "none", "-serial", "none", "-S", "-drive", "file=" + floppy + ",if=floppy,format=raw,readonly=on"}
	if expander {
		args = append(args, "-device", "pxb-pcie,id=pouf-private,bus=pcie.0,bus_nr=128", "-device", "pcie-root-port,id=pouf-port,bus=pouf-private,addr=1e.0,chassis=1")
	}
	args = append(args, "-device", string(device), "-qmp", "unix:"+monitorPath+",server=on,wait=off", "-qtest", "unix:"+qtestPath+",server=on,wait=off")
	if !reprogram && !fixedMSIX {
		args = append(args, "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04")
	}
	cmd := exec.CommandContext(ctx, binaryPath, args...)
	output := &vfioTestOutput{}
	cmd.Stdout, cmd.Stderr = output, output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() { cancel(); <-done }()
	var monitor *QMP
	for ctx.Err() == nil {
		monitor, err = OpenQMP(ctx, monitorPath, io.Discard)
		if err == nil {
			break
		}
		select {
		case err := <-done:
			done <- err
			t.Fatalf("QEMU setup: %v\n%s", err, output.String())
		case <-time.After(20 * time.Millisecond):
		}
	}
	if monitor == nil {
		t.Fatalf("QMP unavailable: %v\n%s", err, output.String())
	}
	defer monitor.Close()
	qtest, err := net.DialTimeout("unix", qtestPath, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer qtest.Close()
	if err := qtest.SetDeadline(time.Now().Add(25 * time.Second)); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(qtest)
	var qtestMu sync.Mutex
	qcommandErr := func(command string) (string, error) {
		qtestMu.Lock()
		defer qtestMu.Unlock()
		if _, err := fmt.Fprintln(qtest, command); err != nil {
			return "", err
		}
		line, err := reader.ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "OK") {
			return "", fmt.Errorf("qtest %q: %q %v", command, line, err)
		}
		return strings.TrimSpace(line), nil
	}
	qcommand := func(command string) string {
		t.Helper()
		line, err := qcommandErr(command)
		if err != nil {
			t.Fatal(err)
		}
		return line
	}
	pci, err := monitor.Execute(ctx, "query-pci")
	if err != nil {
		t.Fatal(err)
	}
	var buses []struct {
		Devices []struct {
			Bus, Slot, Function uint32
			ID                  struct{ Vendor, Device uint16 } `json:"id"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(pci, &buses); err != nil {
		t.Fatal(err)
	}
	var address uint32
	vendor, deviceID := uint16(0x1b36), uint16(0xf00d)
	if enaServer {
		vendor, deviceID = 0x1d0f, 0xec20
	}
	for _, bus := range buses {
		for _, d := range bus.Devices {
			if d.ID.Vendor == vendor && d.ID.Device == deviceID {
				address = 0x80000000 | d.Bus<<16 | d.Slot<<11 | d.Function<<8
			}
		}
	}
	if address == 0 && !expander {
		t.Fatal("external PCI fixture missing")
	}
	setConfig := func(offset uint32, value uint32) {
		t.Helper()
		if q35 {
			base := uint64(0xb00f0000)
			if expander {
				base = 0xb8100000
			}
			qcommand(fmt.Sprintf("writel %#x %#x", base+uint64(offset), value))
			return
		}
		qcommand(fmt.Sprintf("outl 0xcf8 %#x", address|offset))
		qcommand(fmt.Sprintf("outl 0xcfc %#x", value))
	}
	if _, err := monitor.Execute(ctx, "cont"); err != nil {
		t.Fatal(err)
	}
	readByte := func(gpa uint64) uint64 {
		t.Helper()
		fields := strings.Fields(qcommand(fmt.Sprintf("readb %#x", gpa)))
		if len(fields) != 2 {
			t.Fatalf("invalid guest byte: %v", fields)
		}
		value, err := strconv.ParseUint(fields[1], 0, 8)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	halted := false
	for ctx.Err() == nil {
		if readByte(0x500) == 1 {
			cpu := 0
			if targetAP {
				cpu = 1
			}
			value, err := monitor.ExecuteArgs(ctx, "human-monitor-command", map[string]any{"command-line": "info registers", "cpu-index": cpu})
			var registers string
			if err == nil && json.Unmarshal(value, &registers) == nil && strings.Contains(registers, "HLT=1") {
				halted = true
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !halted || readByte(0x501) != 0 {
		target := "BSP"
		if targetAP {
			target = "AP"
		}
		t.Fatalf("%s did not halt before interrupt: %v\n%s", target, ctx.Err(), output.String())
	}
	if expander {
		// Program root-port bus numbers and a 1 MiB forwarding window.
		t.Logf("expander root port before setup: %s", qcommand("readl 0xb80f0000"))
		qcommand("writel 0xb80f0018 0x00818180")
		qcommand("writel 0xb80f0020 0x10001000")
		qcommand("writel 0xb80f0004 0x6")
		t.Logf("expander buses: %s; endpoint: %s", qcommand("readl 0xb80f0018"), qcommand("readl 0xb8100000"))
	}
	// Firmware may reset PCI configuration, so configure MSI after the guest
	// reaches its idle loop, as a guest driver normally would.
	var irq vfioInterrupt
	if enaServer {
		setConfig(0x10, 0x10000000)
		setConfig(0x14, 0x10004000)
		setConfig(0x04, 0x6)
		qcommand("writel 0x10004000 0xfee00000")
		qcommand("writel 0x10004004 0")
		qcommand("writel 0x10004008 0x51")
		qcommand("writel 0x1000400c 1")
		setConfig(0x50, 0x80000011)
		// ENA GET_FEATURE(device attributes), with admin interrupts enabled.
		qcommand("writel 0x10000 0x01080017")
		qcommand("writeb 0x10011 1")
		qcommand("writel 0x10000010 0x10000")
		qcommand("writel 0x10000014 0")
		qcommand("writel 0x10000018 0x00400002")
		qcommand("writel 0x10000020 0x11000")
		qcommand("writel 0x10000024 0")
		qcommand("writel 0x10000028 0x00400002")
		qcommand("writel 0x1000004c 0")
		qcommand("writel 0x1000002c 1")
		for ctx.Err() == nil && readByte(0x11003) != 1 {
			time.Sleep(time.Millisecond)
		}
		if ctx.Err() != nil || readByte(0x11002) != 0 {
			t.Fatalf("ENA admin completion failed: %v", ctx.Err())
		}
		time.Sleep(100 * time.Millisecond)
		if readByte(0x501) != 0 {
			t.Fatal("masked ENA interrupt reached guest")
		}
		if value := readByte(0x10004800); value&1 == 0 {
			t.Fatalf("ENA pending bit not visible before eventfd assignment: %#x", value)
		}
		qcommand("writel 0x1000400c 0")
		if value := readByte(0x10004800); value&1 != 0 {
			t.Fatalf("ENA pending bit remained set after assignment: %#x", value)
		}
	} else if msixProbe {
		select {
		case irq = <-irqReady:
		case <-ctx.Done():
			t.Fatal("missing interrupt relay")
		}
		setConfig(0x10, 0x10000000)
		setConfig(0x04, 0x6)
		qcommand("writel 0x10000000 0xfee00000")
		qcommand("writel 0x10000004 0")
		qcommand("writel 0x10000008 0x51")
		qcommand("writel 0x1000000c 1")
		for len(configured) > 0 {
			<-configured
		}
		setConfig(0x50, 0x80000011)
		select {
		case fds := <-configured:
			if fds != 0 {
				t.Fatalf("masked MSI-X vector unexpectedly assigned %d descriptors", fds)
			}
		case err := <-serverDone:
			t.Fatalf("MSI-X setup: %v", err)
		case <-ctx.Done():
			t.Fatal("no MSI-X mask configuration")
		}
		if remask {
			qcommand("writel 0x1000000c 0")
			select {
			case fds := <-configured:
				if fds != 1 {
					t.Fatalf("unmasked vector assigned %d descriptors", fds)
				}
			case <-ctx.Done():
				t.Fatal("no MSI-X eventfd assignment")
			}
			priorWrites := tableWrites.Load()
			priorActions := maskActions.Load()
			qcommand("writel 0x1000000c 1")
			t.Logf("MSI-X remask backend control writes: %d, IRQ mask actions: %d", tableWrites.Load()-priorWrites, maskActions.Load()-priorActions)
		}
		if err := irq.Signal(0); err != nil {
			t.Fatalf("queue masked MSI-X: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
		if readByte(0x501) != 0 {
			t.Fatal("masked MSI-X reached guest")
		}
		priorReads := pbaReads.Load()
		pba := strings.Fields(qcommand("readl 0x10000800"))
		if len(pba) != 2 {
			t.Fatalf("invalid MSI-X pending-bit response: %v", pba)
		}
		pending, err := strconv.ParseUint(pba[1], 0, 32)
		if err != nil {
			t.Fatalf("invalid MSI-X pending bit: %v %v", pba, err)
		}
		if !remask && (pending&1 == 0 || pbaReads.Load() == priorReads) {
			t.Fatalf("masked MSI-X pending bit not forwarded: %#x, reads %d", pending, pbaReads.Load()-priorReads)
		}
		if remask {
			t.Logf("remasked MSI-X guest-visible PBA: %#x", pending)
		}
		qcommand("writel 0x1000000c 0")
		if !remask {
			select {
			case fds := <-configured:
				if fds != 1 {
					t.Fatalf("unmasked MSI-X vector assigned %d descriptors", fds)
				}
			case <-ctx.Done():
				t.Fatal("no MSI-X eventfd assignment")
			}
		}
		pba = strings.Fields(qcommand("readl 0x10000800"))
		if len(pba) != 2 {
			t.Fatalf("invalid unmasked MSI-X pending-bit response: %v", pba)
		}
		if value, err := strconv.ParseUint(pba[1], 0, 32); err != nil || value&1 != 0 {
			t.Fatalf("unmasked MSI-X pending bit: %v %v", pba, err)
		}
	} else if fixedMSIX {
		setConfig(0x10, 0x10000000)
		setConfig(0x04, 0x6)
		if expander {
			t.Logf("expander endpoint BAR before MSI-X: %s; identity: %s", qcommand("readl 0xb8100010"), qcommand("readl 0xb8100000"))
		}
		indices := []uint32{0x51, 0xf3}
		if targetAP {
			indices = []uint32{0x151}
		}
		for _, index := range indices {
			base := uint64(0x10000000) + uint64(index)*16
			for i, value := range []uint32{0xfee00000 | (index>>8)<<12, 0, index & 0xff, 0} {
				qcommand(fmt.Sprintf("writel %#x %#x", base+uint64(i)*4, value))
			}
		}
		setConfig(0x50, 0x80000011)
	} else {
		setConfig(0x04, 0x4)
		if !reprogram {
			setConfig(0x54, 0xfee00000)
			setConfig(0x58, 0x51)
			setConfig(0x50, 0x00010005)
		}
	}
	if !msixProbe && !reprogram && !fixedMSIX {
		select {
		case irq = <-irqReady:
		case err := <-serverDone:
			t.Fatalf("IRQ setup: %v\n%s", err, output.String())
		case <-ctx.Done():
			t.Fatalf("no MSI eventfd: %v\n%s", ctx.Err(), output.String())
		}
		if err := irq.Signal(0); err != nil {
			t.Fatalf("signal eventfd: %v", err)
		}
	}
	var dispatch *vfiouser.InterruptDispatcher
	if fixedMSIX {
		first := uint32(0x51)
		if targetAP {
			first = 0x151
		}
		for {
			err := bridge.SignalVector(first)
			if err == nil {
				break
			}
			if !errors.Is(err, syscall.ENXIO) || ctx.Err() != nil {
				t.Fatalf("signal first MSI-X vector: %v", err)
			}
			time.Sleep(time.Millisecond)
		}
	}
	if reprogram {
		dispatch, err = vfiouser.NewInterruptDispatcher(2, func(deliverCtx context.Context, r vfiouser.InterruptRequest) error {
			for _, w := range [][2]uint32{{0x54, 0xfee00000 | r.VP<<12}, {0x58, uint32(r.Vector)}, {0x50, 0x00010005}} {
				if _, err := qcommandErr(fmt.Sprintf("outl 0xcf8 %#x", address|w[0])); err != nil {
					return err
				}
				if _, err := qcommandErr(fmt.Sprintf("outl 0xcfc %#x", w[1])); err != nil {
					return err
				}
			}
			// Registration may be in flight after PCI programming. ENXIO
			// does not queue a signal against an unprogrammed route.
			for {
				err := bridge.Signal()
				if !errors.Is(err, syscall.ENXIO) {
					return err
				}
				select {
				case <-deliverCtx.Done():
					return deliverCtx.Err()
				case <-time.After(time.Millisecond):
				}
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		defer dispatch.Close()
		if err := dispatch.Submit(vfiouser.InterruptRequest{ID: 1, VP: 0, Vector: 0x51}); err != nil {
			t.Fatal(err)
		}
	}
	for ctx.Err() == nil && readByte(0x501) == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if ctx.Err() != nil || readByte(0x501) != 1 {
		t.Fatalf("MSI did not reach the halted target: %v\n%s", ctx.Err(), output.String())
	}
	if fixedMSIX && !targetAP {
		for {
			err := bridge.SignalVector(0xf3)
			if err == nil {
				break
			}
			if !errors.Is(err, syscall.ENXIO) || ctx.Err() != nil {
				t.Fatalf("signal second MSI-X vector: %v", err)
			}
			time.Sleep(time.Millisecond)
		}
		for ctx.Err() == nil && readByte(0x501) != 2 {
			time.Sleep(20 * time.Millisecond)
		}
		if ctx.Err() != nil {
			t.Fatalf("second MSI-X vector did not reach guest: %v\n%s", ctx.Err(), output.String())
		}
	}
	if reprogram {
		if err := dispatch.Submit(vfiouser.InterruptRequest{ID: 2, VP: 0, Vector: 0xf3}); err != nil {
			t.Fatal(err)
		}
		// The first vector remains in service in this fixture. 0xf3 has a
		// higher APIC priority than 0x51, so it can be delivered separately.
		for ctx.Err() == nil {
			value, err := monitor.ExecuteArgs(ctx, "human-monitor-command", map[string]any{"command-line": "info registers", "cpu-index": 0})
			var registers string
			if err == nil && json.Unmarshal(value, &registers) == nil && strings.Contains(registers, "HLT=1") {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if ctx.Err() != nil {
			t.Fatal("BSP did not return to halt after first interrupt")
		}
		if err := dispatch.Acknowledge(1); err != nil {
			t.Fatalf("acknowledge first MSI: %v", err)
		}
		for ctx.Err() == nil && readByte(0x501) != 2 {
			time.Sleep(20 * time.Millisecond)
		}
		if ctx.Err() != nil {
			t.Fatalf("reprogrammed MSI did not reach halted BSP: %v; dispatcher: %v\n%s", ctx.Err(), dispatch.Err(), output.String())
		}
		if err := dispatch.Acknowledge(2); err != nil {
			t.Fatalf("acknowledge second MSI: %v", err)
		}
		dispatch.Close()
	}
	if _, err := monitor.Execute(ctx, "quit"); err != nil {
		t.Fatal(err)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("vfio-user fixture: %v", err)
	}
}
