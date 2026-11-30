// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package ebsvfio

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"pouf/internal/nitro/nvme"
	"pouf/internal/vfiouser"
)

// TestTCGMediatedNVMeReadCode uses the actual NVMe controller and ordered
// endpoint register handler against real QEMU memory. The host drives the
// registers directly; this is not a vfio-user PCI or OS boot test.
func TestTCGMediatedNVMeReadCode(t *testing.T) {
	qemu := os.Getenv("POUF_TEST_TCG_DMA_QEMU")
	if qemu == "" {
		t.Skip("set POUF_TEST_TCG_DMA_QEMU to qemu-system-aarch64")
	}
	as, err := exec.LookPath("aarch64-linux-gnu-as")
	if err != nil {
		t.Fatal(err)
	}
	objcopy, err := exec.LookPath("aarch64-linux-gnu-objcopy")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	obj, bios := filepath.Join(dir, "guest.o"), filepath.Join(dir, "guest.bin")
	for _, cmd := range []*exec.Cmd{exec.Command(as, "-o", obj, "testdata/tcg_nvme_dma_arm64.s"), exec.Command(objcopy, "-O", "binary", obj, bios)} {
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %v: %s", cmd.Args, err, out)
		}
	}
	for _, mode := range []string{"shared", "mediated"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			ramPath, serialPath, qtestPath := filepath.Join(dir, "ram"), filepath.Join(dir, "serial"), filepath.Join(dir, "qtest.sock")
			ramFile, err := os.OpenFile(ramPath, os.O_CREATE|os.O_RDWR, 0600)
			if err != nil {
				t.Fatal(err)
			}
			defer ramFile.Close()
			if err := ramFile.Truncate(128 << 20); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, qemu, "-machine", "virt,accel=tcg,memory-backend=ram", "-cpu", "cortex-a57", "-m", "128M", "-object", "memory-backend-file,id=ram,mem-path="+ramPath+",size=128M,share=on", "-bios", bios, "-nographic", "-monitor", "none", "-serial", "file:"+serialPath, "-qtest", "unix:"+qtestPath+",server=on,wait=off")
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
			waitSerial := func(n int) string {
				t.Helper()
				for ctx.Err() == nil {
					b, _ := os.ReadFile(serialPath)
					if len(b) >= n {
						return string(b)
					}
					time.Sleep(10 * time.Millisecond)
				}
				log.Sync()
				b, _ := os.ReadFile(log.Name())
				t.Fatalf("guest serial timeout: %s", b)
				return ""
			}
			if got := waitSerial(1); got != "1" {
				t.Fatalf("initial instruction: %q", got)
			}
			fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			pfile := os.NewFile(uintptr(fds[0]), "dma-peer")
			pc, err := net.FileConn(pfile)
			pfile.Close()
			if err != nil {
				unix.Close(fds[1])
				t.Fatal(err)
			}
			peer, err := vfiouser.NewPeer(pc.(*net.UnixConn))
			if err != nil {
				pc.Close()
				unix.Close(fds[1])
				t.Fatal(err)
			}
			defer peer.Close()
			defer unix.Close(fds[1])
			space, err := vfiouser.NewDMASpace(ctx, peer, vfiouser.MaxDMATransfer)
			if err != nil {
				t.Fatal(err)
			}
			defer space.Close(context.Background())
			mapData := make([]byte, 32)
			binary.LittleEndian.PutUint32(mapData, 32)
			binary.LittleEndian.PutUint32(mapData[4:], 7)
			binary.LittleEndian.PutUint64(mapData[16:], 0x40000000)
			binary.LittleEndian.PutUint64(mapData[24:], 128<<20)
			if err := space.Map(vfiouser.Message{Data: mapData, FDs: []int{int(ramFile.Fd())}}); err != nil {
				t.Fatal(err)
			}
			var memory nvme.GuestMemory = space
			if mode == "mediated" {
				qc, err := net.DialTimeout("unix", qtestPath, 5*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				writer, err := vfiouser.NewQTestMemoryWriter(qc)
				if err != nil {
					t.Fatal(err)
				}
				defer writer.Close()
				// This fixed virt machine has no IOMMU: PCI DMA addresses match
				// guest physical addresses for the test's one mapped RAM region.
				guard, err := vfiouser.NewMediatedDMAGuard(space, writer, func(a uint64, _ int) (uint64, error) { return a, nil }, func() { _ = cmd.Process.Kill(); <-exited })
				if err != nil {
					t.Fatal(err)
				}
				memory = testMediatedMemory{space, guard}
			}
			disk, err := os.Create(filepath.Join(dir, "disk.raw"))
			if err != nil {
				t.Fatal(err)
			}
			defer disk.Close()
			if err := disk.Truncate(1 << 20); err != nil {
				t.Fatal(err)
			}
			// A single sector contains MOV W0,#2; RET followed by zero padding.
			sector := make([]byte, 512)
			copy(sector, []byte{0x40, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6})
			if _, err := disk.WriteAt(sector, 0); err != nil {
				t.Fatal(err)
			}
			irq, err := vfiouser.NewIRQRelay(2, vectorCount)
			if err != nil {
				t.Fatal(err)
			}
			defer irq.Close()
			identity := nvme.Identity{Provider: nvme.GCE, DeviceName: "boot-disk", CapacityBytes: 1 << 20, BlockSize: 512}
			regs, err := nvme.NewRegistersWithBackendVectors(memory, identity, disk, vectorCount, irq.Signal)
			if err != nil {
				t.Fatal(err)
			}
			for _, op := range []struct {
				off   uint32
				width int
				value uint64
			}{{nvme.RegAQA, 4, 3<<16 | 3}, {nvme.RegASQ, 8, 0x40004000}, {nvme.RegACQ, 8, 0x40005000}, {nvme.RegCC, 4, 4<<20 | 6<<16 | 1}} {
				if err := regs.Write(op.off, op.width, op.value); err != nil {
					t.Fatal(err)
				}
			}
			worker, err := nvme.NewRegisterWorker(regs, 8, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer worker.Close(context.Background())
			d := device{space: space, regs: &testWorkerRegisters{RegisterWorker: worker}, irq: irq}
			writeReg := func(offset uint64, value uint32) {
				t.Helper()
				var b [4]byte
				binary.LittleEndian.PutUint32(b[:], value)
				_, code, fatal := d.handle(ctx, request(10, 0, offset, 4, b[:]))
				if code != 0 || fatal != nil {
					t.Fatalf("write %#x: errno=%d error=%v", offset, code, fatal)
				}
			}
			waitIdle := func() {
				t.Helper()
				if err := worker.WaitIdle(ctx); err != nil {
					t.Fatal(err)
				}
			}
			admin := make([]byte, 128)
			// Create I/O CQ 1 and SQ 1, each with four entries.
			admin[0] = 5
			binary.LittleEndian.PutUint16(admin[2:], 1)
			binary.LittleEndian.PutUint64(admin[24:], 0x40006000)
			binary.LittleEndian.PutUint32(admin[40:], 3<<16|1)
			binary.LittleEndian.PutUint32(admin[44:], 1)
			sq := admin[64:]
			sq[0] = 1
			binary.LittleEndian.PutUint16(sq[2:], 2)
			binary.LittleEndian.PutUint64(sq[24:], 0x40007000)
			binary.LittleEndian.PutUint32(sq[40:], 3<<16|1)
			binary.LittleEndian.PutUint32(sq[44:], 1<<16|1)
			if _, err := ramFile.WriteAt(admin, 0x4000); err != nil {
				t.Fatal(err)
			}
			writeReg(nvme.RegAdminSQTail, 2)
			waitIdle()
			adminCQ := make([]byte, 32)
			if _, err := ramFile.ReadAt(adminCQ, 0x5000); err != nil {
				t.Fatal(err)
			}
			for i, id := range []uint16{1, 2} {
				entry := adminCQ[i*16:]
				if binary.LittleEndian.Uint16(entry[12:]) != id || binary.LittleEndian.Uint16(entry[14:]) != 1 {
					t.Fatalf("admin completion %d: %x", i, entry[:16])
				}
			}
			ioCommand := make([]byte, 64)
			ioCommand[0] = 2
			binary.LittleEndian.PutUint16(ioCommand[2:], 3)
			binary.LittleEndian.PutUint32(ioCommand[4:], 1)
			binary.LittleEndian.PutUint64(ioCommand[24:], 0x40001000)
			if _, err := ramFile.WriteAt(ioCommand, 0x7000); err != nil {
				t.Fatal(err)
			}
			writeReg(nvme.RegAdminSQTail+8, 1)
			waitIdle()
			ioCQ := make([]byte, 16)
			if _, err := ramFile.ReadAt(ioCQ, 0x6000); err != nil {
				t.Fatal(err)
			}
			if binary.LittleEndian.Uint16(ioCQ[12:]) != 3 || binary.LittleEndian.Uint16(ioCQ[14:]) != 1 {
				t.Fatalf("NVMe read completion: %x", ioCQ)
			}
			if err := memory.WriteGuest(0x40002000, []byte{1, 0, 0, 0}); err != nil {
				t.Fatal(err)
			}
			result := waitSerial(2)
			if result != "11" && result != "12" {
				t.Fatalf("unexpected code execution: %q", result)
			}
			if mode == "mediated" && result != "12" {
				t.Fatalf("NVMe mediated DMA left stale code: %q", result)
			}
			t.Logf("%s NVMe disk read: guest serial %q", mode, result)
		})
	}
}
