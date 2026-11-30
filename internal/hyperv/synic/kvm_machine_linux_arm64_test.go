// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func TestKVMARM64MachineRejectsInvalidTopology(t *testing.T) {
	data := testMappedRAM(t, 4096)
	base := KVMARM64MachineConfig{RAM: []KVMRAMRegion{{GPA: 0, Data: data}}, VPs: 2, Distributor: 0x8000000, Redistributor: 0x80a0000, SynICVector: 0x51, SynICPPI: 18, Interrupt: func(int) error { return nil }}
	tests := []struct {
		name string
		edit func(*KVMARM64MachineConfig)
	}{
		{"no cpus", func(c *KVMARM64MachineConfig) { c.VPs = 0 }},
		{"too many cpus", func(c *KVMARM64MachineConfig) { c.VPs = 257 }},
		{"no interrupt", func(c *KVMARM64MachineConfig) { c.Interrupt = nil }},
		{"bad vector", func(c *KVMARM64MachineConfig) { c.SynICVector = 15 }},
		{"bad ppi", func(c *KVMARM64MachineConfig) { c.SynICPPI = 32 }},
		{"missing physical timer", func(c *KVMARM64MachineConfig) { c.VirtualTimerPPI = 20 }},
		{"bad timer", func(c *KVMARM64MachineConfig) { c.VirtualTimerPPI, c.PhysicalTimerPPI = 32, 19 }},
		{"duplicate timers", func(c *KVMARM64MachineConfig) { c.VirtualTimerPPI, c.PhysicalTimerPPI = 20, 20 }},
		{"timer overlaps synic", func(c *KVMARM64MachineConfig) { c.VirtualTimerPPI, c.PhysicalTimerPPI = 20, 18 }},
		{"unaligned distributor", func(c *KVMARM64MachineConfig) { c.Distributor++ }},
		{"overlapping controllers", func(c *KVMARM64MachineConfig) { c.Redistributor = c.Distributor }},
		{"RAM overlaps distributor", func(c *KVMARM64MachineConfig) { c.Distributor = 0 }},
		{"RAM overlaps redistributor", func(c *KVMARM64MachineConfig) { c.Redistributor = 0 }},
		{"address overflow", func(c *KVMARM64MachineConfig) { c.Redistributor = ^uint64(0) - 65535 }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			tc.edit(&c)
			if m, err := NewKVMARM64Machine(context.Background(), c); !errors.Is(err, ErrConfig) || m != nil {
				t.Fatalf("invalid machine: %v %v", m, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if m, err := NewKVMARM64Machine(ctx, base); !errors.Is(err, context.Canceled) || m != nil {
		t.Fatalf("canceled machine: %v %v", m, err)
	}
}

func TestKVMARM64SPILevel(t *testing.T) {
	if os.Getenv("POUF_TEST_KVM_ARM64") != "1" {
		t.Skip("set POUF_TEST_KVM_ARM64=1 on a Linux/ARM64 KVM host")
	}
	ram := testMappedRAM(t, 4096)
	m, err := NewKVMARM64Machine(context.Background(), KVMARM64MachineConfig{RAM: []KVMRAMRegion{{GPA: 0, Data: ram}}, VPs: 1, Distributor: 0x8000000, Redistributor: 0x80a0000, SynICVector: 0x51, SynICPPI: 18, Interrupt: func(tid int) error { return syscall.Tgkill(syscall.Getpid(), tid, syscall.SIGURG) }})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	for _, id := range []uint32{0, 31, 1020} {
		if err := m.SetSPILevel(id, true); !errors.Is(err, ErrConfig) {
			t.Fatalf("invalid ID %d: %v", id, err)
		}
	}
	// Read the distributor's pending state while the vCPU is stopped. The
	// default GIC configuration makes this a level-triggered SPI.
	readPending := func() uint32 {
		t.Helper()
		var value uint32
		var pin runtime.Pinner
		pin.Pin(&value)
		defer pin.Unpin()
		a := kvmGICAttribute{group: 1, attribute: 0x204, address: uint64(uintptr(unsafe.Pointer(&value)))}
		if err := machinePtr(m.gicFD, kvmGetDeviceAttributeRequest, unsafe.Pointer(&a)); err != nil {
			t.Fatal(err)
		}
		runtime.KeepAlive(&value)
		return value
	}
	if err := m.SetSPILevel(MSVMPL011ConsoleInterrupt, true); err != nil {
		t.Fatal(err)
	}
	if got := readPending(); got&2 == 0 {
		t.Fatalf("asserted SPI not pending: %#x", got)
	}
	if err := m.SetSPILevel(MSVMPL011ConsoleInterrupt, false); err != nil {
		t.Fatal(err)
	}
	// Deassertion does not erase an already latched pending interrupt. Restore
	// the distributor pending register to zero, then check the low line stays
	// clear. KVM device attributes use state-restore semantics here.
	value := uint32(0)
	var pin runtime.Pinner
	pin.Pin(&value)
	defer pin.Unpin()
	a := kvmGICAttribute{group: 1, attribute: 0x204, address: uint64(uintptr(unsafe.Pointer(&value)))}
	if err := machinePtr(m.gicFD, kvmSetDeviceAttributeRequest, unsafe.Pointer(&a)); err != nil {
		t.Fatal(err)
	}
	runtime.KeepAlive(&value)
	if got := readPending(); got&2 != 0 {
		t.Fatalf("deasserted SPI still pending: %#x", got)
	}
	uart, err := NewMSVMPL011(MSVMPL011ConsoleBase, 24_000_000, time.Now, func(byte) error { return nil }, func(level bool) error { return m.SetSPILevel(MSVMPL011ConsoleInterrupt, level) })
	if err != nil {
		t.Fatal(err)
	}
	var reg [4]byte
	binary.LittleEndian.PutUint32(reg[:], 0x10)
	if err := uart.Access(MSVMPL011ConsoleBase+0x38, reg[:], true); err != nil {
		t.Fatal(err)
	}
	if n, err := uart.Receive([]byte("0123456789abcdef")); n != 16 || err != nil {
		t.Fatalf("serial input: %d %v", n, err)
	}
	if got := readPending(); got&2 == 0 {
		t.Fatalf("serial input did not assert GIC SPI: %#x", got)
	}
	for range 16 {
		if err := uart.Access(MSVMPL011ConsoleBase, reg[:], false); err != nil {
			t.Fatal(err)
		}
	}
	if err := machinePtr(m.gicFD, kvmSetDeviceAttributeRequest, unsafe.Pointer(&a)); err != nil {
		t.Fatal(err)
	}
	runtime.KeepAlive(&value)
	if got := readPending(); got&2 != 0 {
		t.Fatalf("drained serial input still asserts GIC SPI: %#x", got)
	}
}

// A guest performs two UART data-register reads through KVM MMIO while the
// receive-timeout SPI is asserted. The line remains high until the FIFO is
// empty, even though the first MMIO exit has completed.
func TestKVMARM64UARTTimeoutPartialRead(t *testing.T) {
	if os.Getenv("POUF_TEST_KVM_ARM64") != "1" {
		t.Skip("set POUF_TEST_KVM_ARM64=1 on a Linux/ARM64 KVM host")
	}
	if os.Getenv("POUF_TEST_KVM_UART_TIMEOUT_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKVMARM64UARTTimeoutPartialRead$", "-test.v")
		cmd.Env = append(os.Environ(), "POUF_TEST_KVM_UART_TIMEOUT_CHILD=1")
		out, err := cmd.CombinedOutput()
		if err != nil || ctx.Err() != nil {
			t.Fatalf("UART child: %v %v\n%s", err, ctx.Err(), out)
		}
		return
	}
	ram := testMappedRAM(t, 4096)
	m, err := NewKVMARM64Machine(context.Background(), KVMARM64MachineConfig{RAM: []KVMRAMRegion{{GPA: 0, Data: ram}}, VPs: 1, Distributor: 0x8000000, Redistributor: 0x80a0000, SynICVector: 0x51, SynICPPI: 18, Interrupt: func(tid int) error { return syscall.Tgkill(syscall.Getpid(), tid, syscall.SIGURG) }})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var levels []bool
	uart, err := NewMSVMPL011(MSVMPL011ConsoleBase, 24_000_000, func() time.Time { return now }, func(byte) error { return nil }, func(level bool) error {
		if err := m.SetSPILevel(MSVMPL011ConsoleInterrupt, level); err != nil {
			return err
		}
		levels = append(levels, level)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	bus, err := NewKVMARM64MMIOBus([]KVMARM64MMIORegion{{Base: MSVMPL011ConsoleBase, Size: 4096, Access: uart.Access}})
	if err != nil {
		t.Fatal(err)
	}
	var mask [4]byte
	binary.LittleEndian.PutUint32(mask[:], 0x40)
	if err := uart.Access(MSVMPL011ConsoleBase+0x38, mask[:], true); err != nil {
		t.Fatal(err)
	}
	if n, err := uart.Receive([]byte("ab")); err != nil || n != 2 {
		t.Fatalf("serial input: %d %v", n, err)
	}
	deadline, armed := uart.Deadline()
	if !armed {
		t.Fatal("receive timeout not armed")
	}
	now = deadline
	if err := uart.Poll(); err != nil || len(levels) != 1 || !levels[0] {
		t.Fatalf("timeout interrupt: %v %v", levels, err)
	}
	binary.LittleEndian.PutUint32(ram[0:], 0xb9400020) // LDR W0, [X1]
	binary.LittleEndian.PutUint32(ram[4:], 0xb9400022) // LDR W2, [X1]
	state := KVMARM64BootState{PC: 0, PSTATE: 5}
	state.X[1] = MSVMPL011ConsoleBase
	if err := m.SetBootState(0, state); err != nil {
		t.Fatal(err)
	}
	_, run, err := m.VCPUAccess(0)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []byte{'a', 'b'} {
		if err := m.VCPUs[0].Run(context.Background(), m.Quiescer); err != nil {
			t.Fatal(err)
		}
		handled, err := bus.Dispatch(run)
		if err != nil || !handled || run[40] != want {
			t.Fatalf("guest UART read %d: handled=%t value=%#x err=%v", i, handled, run[40], err)
		}
		if i == 0 && (len(levels) != 1 || !uart.irq) {
			t.Fatalf("partial read deasserted timeout: %v", levels)
		}
	}
	if len(levels) != 2 || levels[1] || uart.irq {
		t.Fatalf("empty FIFO did not deassert timeout: %v", levels)
	}
}
