// SPDX-License-Identifier: MIT OR Apache-2.0

package nvme

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func ioCommand(op byte, id uint16, lba uint64, blocks uint16, prp1, prp2 uint64) []byte {
	b := make([]byte, 64)
	b[0] = op
	binary.LittleEndian.PutUint16(b[2:], id)
	binary.LittleEndian.PutUint32(b[4:], 1)
	binary.LittleEndian.PutUint64(b[24:], prp1)
	binary.LittleEndian.PutUint64(b[32:], prp2)
	binary.LittleEndian.PutUint64(b[40:], lba)
	binary.LittleEndian.PutUint16(b[48:], blocks-1)
	return b
}
func newTestDisk(t *testing.T) *os.File {
	t.Helper()
	f, err := os.Create(filepath.Join(t.TempDir(), "disk.raw"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	if err := f.Truncate(1 << 20); err != nil {
		t.Fatal(err)
	}
	return f
}

type discardTestDisk struct {
	*os.File
	supported bool
	calls     [][2]int64
	failure   error
	syncs     int
	syncErr   error
}

func (d *discardTestDisk) DiscardSupported() bool { return d.supported }
func (d *discardTestDisk) Sync() error {
	d.syncs++
	if d.syncErr != nil {
		return d.syncErr
	}
	return d.File.Sync()
}
func (d *discardTestDisk) Discard(offset, length int64) error {
	d.calls = append(d.calls, [2]int64{offset, length})
	if d.failure != nil {
		return d.failure
	}
	_, err := d.WriteAt(make([]byte, length), offset)
	return err
}

func TestWriteZeroesDeallocate(t *testing.T) {
	mem := make(ram, 0x8000)
	disk := &discardTestDisk{File: newTestDisk(t), supported: true}
	id := testIdentity()
	id.CapacityBytes = 1 << 20
	ex, err := NewIOExecutor(mem, disk, 4096, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := disk.WriteAt(bytes.Repeat([]byte{0x5a}, 8192), 0); err != nil {
		t.Fatal(err)
	}
	cmd := ioCommand(8, 1, 4, 8, 0, 0)
	binary.LittleEndian.PutUint32(cmd[48:], 7|1<<25|1<<30)
	if status, err := ex.Execute(cmd); status != 0 || err != nil || disk.syncs != 1 || len(disk.calls) != 1 || disk.calls[0] != [2]int64{2048, 4096} {
		t.Fatalf("FUA deallocation: status=%x err=%v calls=%v syncs=%d", status, err, disk.calls, disk.syncs)
	}
	data := make([]byte, 8192)
	if _, err := disk.ReadAt(data, 0); err != nil || !bytes.Equal(data[:2048], bytes.Repeat([]byte{0x5a}, 2048)) || !bytes.Equal(data[2048:6144], make([]byte, 4096)) || !bytes.Equal(data[6144:], bytes.Repeat([]byte{0x5a}, 2048)) {
		t.Fatalf("deallocation changed wrong bytes: %v", err)
	}
	disk.failure = errors.New("deallocate failure")
	if _, err := ex.Execute(cmd); !errors.Is(err, disk.failure) || disk.syncs != 1 {
		t.Fatalf("discard failure: %v syncs=%d", err, disk.syncs)
	}
	disk.failure, disk.syncErr = nil, errors.New("sync failure")
	if _, err := ex.Execute(cmd); !errors.Is(err, disk.syncErr) {
		t.Fatalf("FUA sync failure: %v", err)
	}
	disk.supported = false
	if status, err := ex.Execute(cmd); status != statusInvalidField || err != nil {
		t.Fatalf("unsupported DEAC: %x %v", status, err)
	}
	disk.supported, disk.syncErr, disk.calls = true, nil, nil
	id.BlockSize = 4096
	ex, err = NewIOExecutor(mem, disk, 4096, id)
	if err != nil {
		t.Fatal(err)
	}
	cmd = ioCommand(8, 1, 4, 1, 0, 0)
	binary.LittleEndian.PutUint32(cmd[48:], 1<<25)
	if status, err := ex.Execute(cmd); status != 0 || err != nil || len(disk.calls) != 1 || disk.calls[0] != [2]int64{16384, 4096} {
		t.Fatalf("4 KiB block deallocation: status=%x err=%v calls=%v", status, err, disk.calls)
	}
}

func TestDatasetManagement(t *testing.T) {
	mem := make(ram, 0x10000)
	disk := &discardTestDisk{File: newTestDisk(t), supported: true}
	id := testIdentity()
	id.CapacityBytes = 1 << 20
	regs, err := NewRegistersWithBackend(mem, id, disk, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller, _ := regs.identity.IdentifyController()
	namespace, _ := regs.identity.IdentifyNamespace()
	if binary.LittleEndian.Uint16(controller[520:])&(1<<2) == 0 || namespace[33] != 9 {
		t.Fatal("discard capability not advertised")
	}
	ex, err := NewIOExecutor(mem, disk, 4096, id)
	if err != nil {
		t.Fatal(err)
	}
	cmd := ioCommand(9, 1, 1, 1, 0x3000, 0) // two descriptors
	binary.LittleEndian.PutUint32(cmd[44:], 4)
	binary.LittleEndian.PutUint32(mem[0x3004:], 2)
	binary.LittleEndian.PutUint64(mem[0x3008:], 4)
	binary.LittleEndian.PutUint32(mem[0x3014:], 1)
	binary.LittleEndian.PutUint64(mem[0x3018:], 10)
	if _, err := disk.WriteAt(bytes.Repeat([]byte{0xa5}, 8192), 0); err != nil {
		t.Fatal(err)
	}
	if status, err := ex.Execute(cmd); status != 0 || err != nil {
		t.Fatalf("deallocate: status=%x err=%v", status, err)
	}
	if len(disk.calls) != 2 || disk.calls[0] != [2]int64{2048, 1024} || disk.calls[1] != [2]int64{5120, 512} {
		t.Fatalf("wrong deallocation ranges: %v", disk.calls)
	}
	data := make([]byte, 8192)
	if _, err := disk.ReadAt(data, 0); err != nil {
		t.Fatal(err)
	}
	for i, value := range data {
		want := byte(0xa5)
		if i >= 2048 && i < 3072 || i >= 5120 && i < 5632 {
			want = 0
		}
		if value != want {
			t.Fatalf("unexpected byte at %d: %x", i, value)
		}
	}
	disk.calls = nil
	binary.LittleEndian.PutUint64(mem[0x3018:], 2048)
	if status, err := ex.Execute(cmd); status != statusLBAOutOfRange || err != nil || len(disk.calls) != 0 {
		t.Fatalf("invalid later range: %x %v %v", status, err, disk.calls)
	}
	binary.LittleEndian.PutUint64(mem[0x3018:], 10)
	for _, corrupt := range []func([]byte){
		func(c []byte) { binary.LittleEndian.PutUint32(c[40:], 0x100) },
		func(c []byte) { binary.LittleEndian.PutUint32(c[44:], 8) },
		func(c []byte) { binary.LittleEndian.PutUint64(c[48:], 1) },
		func(c []byte) { binary.LittleEndian.PutUint64(c[24:], 0x3001) },
	} {
		invalid := append([]byte(nil), cmd...)
		corrupt(invalid)
		if status, err := ex.Execute(invalid); status != statusInvalidField || err != nil || len(disk.calls) != 0 {
			t.Fatalf("malformed request: status=%x err=%v calls=%v", status, err, disk.calls)
		}
	}
	binary.LittleEndian.PutUint32(cmd[44:], 1) // advisory hint, no deallocation
	if status, err := ex.Execute(cmd); status != 0 || err != nil || len(disk.calls) != 0 {
		t.Fatalf("advisory request: %x %v %v", status, err, disk.calls)
	}
	binary.LittleEndian.PutUint32(cmd[44:], 4)
	disk.failure = errors.New("discard failure")
	if _, err := ex.Execute(cmd); !errors.Is(err, disk.failure) {
		t.Fatalf("backend failure not propagated: %v", err)
	}
	disk.supported = false
	regs, _ = NewRegistersWithBackend(mem, id, disk, nil)
	controller, _ = regs.identity.IdentifyController()
	namespace, _ = regs.identity.IdentifyNamespace()
	if binary.LittleEndian.Uint16(controller[520:])&(1<<2) != 0 || namespace[33] != 0 {
		t.Fatal("unsupported discard advertised")
	}
	if status, err := ex.Execute(cmd); status != statusInvalidOpcode || err != nil {
		t.Fatalf("unsupported deallocation: %x %v", status, err)
	}
	disk.supported, disk.failure, disk.calls = true, nil, nil
	id.BlockSize = 4096
	ex, err = NewIOExecutor(mem, disk, 4096, id)
	if err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint32(cmd[40:], 0)
	binary.LittleEndian.PutUint32(mem[0x3004:], 1)
	binary.LittleEndian.PutUint64(mem[0x3008:], 4)
	if status, err := ex.Execute(cmd); status != 0 || err != nil || len(disk.calls) != 1 || disk.calls[0] != [2]int64{16384, 4096} {
		t.Fatalf("4 KiB logical block deallocation: status=%x err=%v calls=%v", status, err, disk.calls)
	}
}
func TestIOQueueReadWriteFlush(t *testing.T) {
	m := make(ram, 0x10000)
	f := newTestDisk(t)
	id := testIdentity()
	id.CapacityBytes = 1 << 20
	ex, err := NewIOExecutor(m, f, 4096, id)
	if err != nil {
		t.Fatal(err)
	}
	interrupts := 0
	q, err := NewIOQueue(ex, 7, 0x1000, 0x2000, 4, 4, func() error { interrupts++; return nil })
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("12345678"), 128)
	copy(m[0x3e00:], payload[:512])
	copy(m[0x5000:], payload[512:])
	write := ioCommand(1, 1, 12, 2, 0x3e00, 0x5000)
	binary.LittleEndian.PutUint32(write[48:], 1|1<<30)
	copy(m[0x1000:], write)
	copy(m[0x1040:], ioCommand(2, 2, 12, 2, 0x6000, 0))
	copy(m[0x1080:], ioCommand(0, 3, 0, 1, 0, 0))
	if n, err := q.Submit(3, 4); n != 3 || err != nil {
		t.Fatalf("submit: %d %v", n, err)
	}
	if interrupts != 1 || !bytes.Equal(m[0x6000:0x6400], payload) {
		t.Fatal("readback or interrupt failed")
	}
	for i := 0; i < 3; i++ {
		c := m[0x2000+i*16:]
		if binary.LittleEndian.Uint16(c[10:]) != 7 || binary.LittleEndian.Uint16(c[12:]) != uint16(i+1) || binary.LittleEndian.Uint16(c[14:]) != 1 {
			t.Fatalf("completion %d: %x", i, c[:16])
		}
	}
	disk := make([]byte, 1024)
	if _, err := f.ReadAt(disk, 12*512); err != nil || !bytes.Equal(disk, payload) {
		t.Fatalf("disk content: %v", err)
	}
}
func TestIORejectsInvalidCommands(t *testing.T) {
	m := make(ram, 0x10000)
	f := newTestDisk(t)
	id := testIdentity()
	id.CapacityBytes = 1 << 20
	ex, _ := NewIOExecutor(m, f, 4096, id)
	cases := []struct {
		name   string
		cmd    []byte
		status byte
	}{
		{"opcode", ioCommand(0xff, 0, 0, 1, 0x3000, 0), statusInvalidOpcode},
		{"range", ioCommand(2, 0, 2047, 2, 0x3000, 0), statusLBAOutOfRange},
		{"overflow", ioCommand(2, 0, ^uint64(0), 1, 0x3000, 0), statusLBAOutOfRange},
		{"PRP alignment", ioCommand(2, 0, 0, 1, 0x3001, 0), statusInvalidField},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, err := ex.Execute(tc.cmd)
			if err != nil || status != tc.status {
				t.Fatalf("status=%#x err=%v", status, err)
			}
		})
	}
	cmd := ioCommand(1, 0, 0, 1, 0x3000, 0)
	binary.LittleEndian.PutUint32(cmd[4:], 2)
	if s, _ := ex.Execute(cmd); s != statusInvalidNamespace {
		t.Fatalf("namespace status %#x", s)
	}
}

type brokenDisk struct{ *os.File }

func (b brokenDisk) WriteAt(p []byte, off int64) (int, error) { return 0, io.ErrShortWrite }
func TestIOQueueBackendErrorIsTerminal(t *testing.T) {
	m := make(ram, 0x8000)
	id := testIdentity()
	id.CapacityBytes = 1 << 20
	ex, _ := NewIOExecutor(m, brokenDisk{newTestDisk(t)}, 4096, id)
	q, _ := NewIOQueue(ex, 1, 0x1000, 0x2000, 2, 2, nil)
	copy(m[0x1000:], ioCommand(1, 4, 0, 1, 0x3000, 0))
	if _, err := q.Submit(1, 2); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("backend error: %v", err)
	}
	if _, err := q.Submit(1, 2); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("error not latched: %v", err)
	}
	if m[0x200e] != 0 {
		t.Fatal("failed command completed")
	}
}

func TestIOCompletionObserverRequiresPublishedCompletion(t *testing.T) {
	mem := failingMemory{ram: make(ram, 0x8000), failWrite: 0x200e}
	id := testIdentity()
	id.CapacityBytes = 1 << 20
	ex, err := NewIOExecutor(mem, newTestDisk(t), 4096, id)
	if err != nil {
		t.Fatal(err)
	}
	q, err := NewIOQueue(ex, 1, 0x1000, 0x2000, 2, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	observed := false
	q.onIOComplete = func(uint16, byte, uint32, uint64, uint16) { observed = true }
	copy(mem.ram[0x1000:], ioCommand(2, 1, 0, 1, 0x3000, 0))
	if _, err := q.Submit(1, 2); !errors.Is(err, errMissing) || observed {
		t.Fatalf("completion observer on failed publication: observed=%t err=%v", observed, err)
	}
}

type countingDisk struct {
	*os.File
	syncs int
}

func (d *countingDisk) Sync() error { d.syncs++; return d.File.Sync() }

func TestIOFlushAndFUA(t *testing.T) {
	m := make(ram, 0x8000)
	disk := &countingDisk{File: newTestDisk(t)}
	id := testIdentity()
	id.CapacityBytes = 1 << 20
	ex, err := NewIOExecutor(m, disk, 4096, id)
	if err != nil {
		t.Fatal(err)
	}
	write := ioCommand(1, 0, 0, 1, 0x3000, 0)
	binary.LittleEndian.PutUint32(write[48:], 1<<30)
	if s, err := ex.Execute(write); s != 0 || err != nil || disk.syncs != 1 {
		t.Fatalf("FUA: status=%d syncs=%d err=%v", s, disk.syncs, err)
	}
	flush := ioCommand(0, 0, 0, 1, 0, 0)
	binary.LittleEndian.PutUint32(flush[4:], ^uint32(0))
	if s, err := ex.Execute(flush); s != 0 || err != nil || disk.syncs != 2 {
		t.Fatalf("flush: status=%d syncs=%d err=%v", s, disk.syncs, err)
	}
	write[1] = 1
	if s, err := ex.Execute(write); s != statusInvalidField || err != nil || disk.syncs != 2 {
		t.Fatalf("fused command: status=%d syncs=%d err=%v", s, disk.syncs, err)
	}
}

func TestNonvolatileWriteCompletion(t *testing.T) {
	mem := make(ram, 0x8000)
	disk := &discardTestDisk{File: newTestDisk(t), supported: true}
	id := testIdentity()
	id.CapacityBytes = 1 << 20
	ctrl, _ := id.IdentifyController()
	if ctrl[525]&1 != 0 {
		t.Fatal("test requires Identify to report no volatile write cache")
	}
	ex, err := NewIOExecutor(mem, disk, 4096, id)
	if err != nil {
		t.Fatal(err)
	}
	dsm := ioCommand(9, 0, 0, 1, 0x4000, 0)
	binary.LittleEndian.PutUint32(dsm[44:], 4)
	binary.LittleEndian.PutUint32(mem[0x4004:], 1)
	deac := ioCommand(8, 0, 4, 1, 0, 0)
	binary.LittleEndian.PutUint32(deac[48:], 1<<25)
	for i, cmd := range [][]byte{ioCommand(1, 0, 0, 1, 0x3000, 0), ioCommand(8, 0, 1, 1, 0, 0), deac, dsm} {
		if status, err := ex.Execute(cmd); status != 0 || err != nil || disk.syncs != i+1 {
			t.Fatalf("opcode %#x: status=%x syncs=%d err=%v", cmd[0], status, disk.syncs, err)
		}
	}
	disk.syncErr = errors.New("sync failure")
	for _, cmd := range [][]byte{ioCommand(1, 0, 0, 1, 0x3000, 0), ioCommand(8, 0, 1, 1, 0, 0), deac, dsm} {
		if _, err := ex.Execute(cmd); !errors.Is(err, disk.syncErr) {
			t.Fatalf("opcode %#x ignored sync failure: %v", cmd[0], err)
		}
	}
	queue, err := NewIOQueue(ex, 1, 0x1000, 0x2000, 4, 4, nil)
	if err != nil {
		t.Fatal(err)
	}
	copy(mem[0x1000:], ioCommand(1, 42, 0, 1, 0x3000, 0))
	if n, err := queue.Submit(1, 1); n != 0 || !errors.Is(err, disk.syncErr) {
		t.Fatalf("sync failure completed command: n=%d err=%v", n, err)
	}
	if !bytes.Equal(mem[0x2000:0x2010], make([]byte, 16)) {
		t.Fatal("completion published after failed sync")
	}
}

func TestCachedZeroesAndDeallocation(t *testing.T) {
	mem := make(ram, 0x8000)
	disk := &discardTestDisk{File: newTestDisk(t), supported: true}
	id := testIdentity()
	id.CapacityBytes = 1 << 20
	ex, err := NewIOExecutor(mem, disk, 4096, id)
	if err != nil {
		t.Fatal(err)
	}
	enabled := true
	ex.volatileEnabled = &enabled
	deac := ioCommand(8, 0, 4, 1, 0, 0)
	binary.LittleEndian.PutUint32(deac[48:], 1<<25)
	dsm := ioCommand(9, 0, 0, 1, 0x4000, 0)
	binary.LittleEndian.PutUint32(dsm[44:], 4)
	binary.LittleEndian.PutUint32(mem[0x4004:], 1)
	for _, cmd := range [][]byte{ioCommand(8, 0, 1, 1, 0, 0), deac, dsm} {
		if status, err := ex.Execute(cmd); status != 0 || err != nil || disk.syncs != 0 {
			t.Fatalf("cached opcode %#x: status=%x syncs=%d err=%v", cmd[0], status, disk.syncs, err)
		}
	}
	if status, err := ex.Execute(ioCommand(0, 0, 0, 1, 0, 0)); status != 0 || err != nil || disk.syncs != 1 {
		t.Fatalf("flush: status=%x syncs=%d err=%v", status, disk.syncs, err)
	}
	binary.LittleEndian.PutUint32(deac[48:], 1<<25|1<<30)
	if status, err := ex.Execute(deac); status != 0 || err != nil || disk.syncs != 2 {
		t.Fatalf("FUA deallocation: status=%x syncs=%d err=%v", status, disk.syncs, err)
	}
}

func TestIOLimitedRetryAndFUARead(t *testing.T) {
	m := make(ram, 0x8000)
	disk := &countingDisk{File: newTestDisk(t)}
	id := testIdentity()
	id.CapacityBytes = 1 << 20
	ex, err := NewIOExecutor(m, disk, 4096, id)
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range []byte{1, 2} {
		c := ioCommand(op, 0, 0, 1, 0x3000, 0)
		binary.LittleEndian.PutUint32(c[48:], 1<<31|1<<30)
		status, err := ex.Execute(c)
		if status != 0 || err != nil {
			t.Fatalf("op=%d status=%d err=%v", op, status, err)
		}
	}
	if disk.syncs != 2 {
		t.Fatalf("FUA syncs=%d", disk.syncs)
	}
}

func TestWriteZeroes(t *testing.T) {
	const size = 4 << 20
	disk := &countingDisk{File: newTestDisk(t)}
	if err := disk.Truncate(size); err != nil {
		t.Fatal(err)
	}
	original := bytes.Repeat([]byte{0xa5}, size)
	if _, err := disk.WriteAt(original, 0); err != nil {
		t.Fatal(err)
	}
	id := testIdentity()
	id.CapacityBytes = size
	ex, err := NewIOExecutor(make(ram, 0x8000), disk, 4096, id)
	if err != nil {
		t.Fatal(err)
	}
	ctrl, _ := id.IdentifyController()
	if binary.LittleEndian.Uint16(ctrl[520:])&(1<<3) == 0 {
		t.Fatal("Write Zeroes not advertised")
	}
	// More than MDTS: no data is transferred over the host interface.
	cmd := ioCommand(8, 0, 16, 4096, 0, 0)
	binary.LittleEndian.PutUint32(cmd[48:], 4095|1<<30)
	if s, err := ex.Execute(cmd); s != 0 || err != nil || disk.syncs != 1 {
		t.Fatalf("write zeroes: status=%d syncs=%d err=%v", s, disk.syncs, err)
	}
	got := make([]byte, size)
	if _, err := disk.ReadAt(got, 0); err != nil {
		t.Fatal(err)
	}
	start, end := 16*512, (16+4096)*512
	if !bytes.Equal(got[:start], original[:start]) || !bytes.Equal(got[start:end], make([]byte, end-start)) || !bytes.Equal(got[end:], original[end:]) {
		t.Fatal("zeroed range or surrounding data incorrect")
	}
	for _, tc := range []struct {
		name string
		cmd  []byte
		want byte
	}{
		{"out of range", ioCommand(8, 0, size/512-1, 2, 0, 0), statusLBAOutOfRange},
		{"overflow", ioCommand(8, 0, ^uint64(0), 1, 0, 0), statusLBAOutOfRange},
		{"unsupported deallocate", func() []byte {
			b := ioCommand(8, 0, 0, 1, 0, 0)
			binary.LittleEndian.PutUint32(b[48:], 1<<25)
			return b
		}(), statusInvalidField},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if s, err := ex.Execute(tc.cmd); s != tc.want || err != nil {
				t.Fatalf("status=%d err=%v", s, err)
			}
		})
	}
	if _, err := disk.ReadAt(original, 0); err != nil || !bytes.Equal(original, got) {
		t.Fatalf("invalid command changed disk: %v", err)
	}
	broken, _ := NewIOExecutor(make(ram, 0x8000), brokenDisk{disk.File}, 4096, id)
	if _, err := broken.Execute(ioCommand(8, 0, 0, 1, 0, 0)); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("backend error not propagated: %v", err)
	}
}

func TestWriteZeroes4KBlocks(t *testing.T) {
	disk := newTestDisk(t)
	id := testIdentity()
	id.CapacityBytes, id.BlockSize = 1<<20, 4096
	data := bytes.Repeat([]byte{0x7f}, 3*4096)
	if _, err := disk.WriteAt(data, 0); err != nil {
		t.Fatal(err)
	}
	ex, err := NewIOExecutor(make(ram, 0x8000), disk, 4096, id)
	if err != nil {
		t.Fatal(err)
	}
	if status, err := ex.Execute(ioCommand(8, 0, 1, 1, 0, 0)); status != 0 || err != nil {
		t.Fatalf("status=%d err=%v", status, err)
	}
	got := make([]byte, len(data))
	if _, err := disk.ReadAt(got, 0); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[:4096], data[:4096]) || !bytes.Equal(got[4096:8192], make([]byte, 4096)) || !bytes.Equal(got[8192:], data[8192:]) {
		t.Fatal("incorrect 4 KiB range")
	}
}
