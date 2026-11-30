// SPDX-License-Identifier: MIT OR Apache-2.0

package storvsp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"pouf/internal/hyperv/synic"
	"pouf/internal/hyperv/vmbus"
	"pouf/internal/image"
)

const storageMessagePage, storageEventPage, storageCallPage = 0xe0000, 0xe1000, 0xe2000

type storageSynICMemory struct{ *testRAM }

func (m storageSynICMemory) Or32(gpa uint64, bits uint32) (uint32, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if gpa%4 != 0 {
		return 0, synic.ErrConfig
	}
	if err := m.Validate(gpa, 4); err != nil {
		return 0, err
	}
	old := le.Uint32(m.data[gpa:])
	le.PutUint32(m.data[gpa:], old|bits)
	return old, nil
}

type storageInjector struct{ count int }

func (i *storageInjector) Inject(vp uint32, vector uint8) (bool, error) {
	if vp != 0 || vector != 0x51 {
		return false, synic.ErrConfig
	}
	i.count++
	return true, nil
}

type synicStorageAdapter struct {
	*synic.Partition
	ram *testRAM
}

func (a synicStorageAdapter) PostMessage(generation uint64, input []byte) (vmbus.Status, error) {
	if err := a.ram.Write(storageCallPage, input); err != nil {
		return 0, err
	}
	return a.Hypercall(generation, 0, synic.CallPostMessage, storageCallPage)
}

func (a synicStorageAdapter) SignalEvent(generation uint64, input uint64) (vmbus.Status, error) {
	return a.Hypercall(generation, 0, synic.CallSignalEvent|synic.CallFast, input)
}

func storageSynICFixture(t *testing.T, factory BackendFactory) (storageAdapter, *testRAM, *storageInjector) {
	t.Helper()
	heart, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	instance := heart
	instance[15]++
	dev, err := NewDevice(instance, "disk-01", factory)
	if err != nil {
		t.Fatal(err)
	}
	m := &testRAM{data: make([]byte, 1024*1024)}
	injector := &storageInjector{}
	p, err := synic.NewPartition(synic.PartitionConfig{Memory: storageSynICMemory{m}, Injector: injector, VPCount: 1, HeartbeatInstance: heart, Devices: []vmbus.AdapterDevice{dev}})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct {
		reg   uint32
		value uint64
	}{{synic.MSRMessagePage, storageMessagePage | 1}, {synic.MSREventPage, storageEventPage | 1}, {synic.MSRSINT0 + 2, 0x51}, {synic.MSRControl, 1}} {
		if err := p.WriteMSR(1, 0, r.reg, r.value); err != nil {
			t.Fatal(err)
		}
	}
	a := synicStorageAdapter{Partition: p, ram: m}
	postMsg(t, a, controlMsg(14, 3<<16, 0, 0x1000, 0, 0x2000, 0, 0x3000, 0))
	postMsg(t, a, controlMsg(3))
	postMsg(t, a, mappingMsg(2, 100, 4, 5, 6, 7))
	open := make([]byte, 148)
	le.PutUint32(open, 5)
	le.PutUint32(open[8:], 2)
	le.PutUint32(open[12:], 42)
	le.PutUint32(open[16:], 100)
	le.PutUint32(open[24:], 2)
	postMsg(t, a, open)
	tick(t, a)
	const slot = storageMessagePage + 2*256
	foundOffer := false
	offerType := dev.Offer().Type
	for count := 0; count < 20; count++ {
		typ, err := m.Load32(slot)
		if err != nil {
			t.Fatal(err)
		}
		if typ == 0 {
			break
		}
		var body [252]byte
		if err := m.Read(slot+4, body[:]); err != nil {
			t.Fatal(err)
		}
		if body[0] >= 24 && le.Uint32(body[12:]) == vmbus.OfferChannel && bytes.Equal(body[20:36], offerType[:]) {
			foundOffer = true
		}
		if err := m.Store32(slot, 0); err != nil {
			t.Fatal(err)
		}
		if err := p.EOM(1, 0); err != nil {
			t.Fatal(err)
		}
	}
	if !foundOffer || injector.count == 0 {
		t.Fatalf("missing storage offer or control interrupt: %v %d", foundOffer, injector.count)
	}
	if err := m.Store32(storageEventPage+2*256, 0); err != nil {
		t.Fatal(err)
	}
	return a, m, injector
}

func TestPreparedRawDiskViaAdapterPreservesSources(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img is unavailable")
	}
	ctx := context.Background()
	root := t.TempDir()
	raw := filepath.Join(root, "input disk.raw")
	base := make([]byte, 1<<20)
	for i := 0; i < 512; i++ {
		base[i] = byte(i)
	}
	base[510], base[511] = 0x55, 0xaa
	if err := os.WriteFile(raw, base, 0600); err != nil {
		t.Fatal(err)
	}
	qcow := filepath.Join(root, "input disk.qcow2")
	if out, err := exec.CommandContext(ctx, "qemu-img", "convert", "-f", "raw", "-O", "qcow2", "--", raw, qcow).CombinedOutput(); err != nil {
		t.Fatalf("create qcow2: %v %s", err, out)
	}
	vhd := filepath.Join(root, "input disk.vhd")
	if out, err := exec.CommandContext(ctx, "qemu-img", "convert", "-f", "raw", "-O", "vpc", "--", raw, vhd).CombinedOutput(); err != nil {
		t.Fatalf("create VHD: %v %s", err, out)
	}
	fixed := filepath.Join(root, "input fixed.vhd")
	if out, err := exec.CommandContext(ctx, "qemu-img", "convert", "-f", "raw", "-O", "vpc", "-o", "subformat=fixed", "--", raw, fixed).CombinedOutput(); err != nil {
		t.Fatalf("create fixed VHD: %v %s", err, out)
	}
	vhdx := filepath.Join(root, "input disk.vhdx")
	if out, err := exec.CommandContext(ctx, "qemu-img", "convert", "-f", "raw", "-O", "vhdx", "--", raw, vhdx).CombinedOutput(); err != nil {
		t.Fatalf("create VHDX: %v %s", err, out)
	}
	for _, source := range []string{raw, qcow, vhd, fixed, vhdx} {
		t.Run(filepath.Base(source), func(t *testing.T) {
			info, err := image.Inspect(ctx, source)
			if err != nil {
				t.Fatal(err)
			}
			prepared, err := PrepareRawDisk(ctx, info, root)
			if err != nil {
				t.Fatal(err)
			}
			dir := prepared.dir
			a, m, _ := storageFixtureWithFactory(t, prepared.Open)
			if err := prepared.Close(); err == nil {
				t.Fatal("closed with a live lease")
			}
			for i, op := range []uint32{OpBegin, OpVersion, OpProperties, OpEnd} {
				p := request(op)
				if op == OpVersion {
					le.PutUint16(p[12:], ProtocolVersion)
				}
				guestPacket(t, m, uint64(i+1), p, false)
				tick(t, a)
				if out := guestCompletion(t, m, uint64(i+1)); le.Uint32(out[8:]) != 0 {
					t.Fatalf("init %x", out)
				}
			}
			guestPacket(t, m, 5, srb([]byte{0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0}, DataRead, 512), true)
			tick(t, a)
			out := guestCompletion(t, m, 5)
			if out[14] != 1 || !bytes.Equal(m.data[20*vmbus.PageSize+vmbus.PageSize-128:21*vmbus.PageSize], base[:128]) || !bytes.Equal(m.data[30*vmbus.PageSize:30*vmbus.PageSize+384], base[128:512]) {
				t.Fatal("guest did not read original boot sector")
			}
			modified := bytes.Repeat([]byte{0xa5}, 512)
			m.Write(20*vmbus.PageSize+vmbus.PageSize-128, modified[:128])
			m.Write(30*vmbus.PageSize, modified[128:])
			guestPacket(t, m, 6, srb([]byte{0x2a, 0, 0, 0, 0, 1, 0, 0, 1, 0}, DataWrite, 512), true)
			tick(t, a)
			out = guestCompletion(t, m, 6)
			if out[14] != 1 {
				t.Fatal("guest write failed")
			}
			postMsg(t, a, controlMsg(7, 2))
			if _, err = a.Reset(); err != nil {
				t.Fatal(err)
			}
			lease, err := prepared.Open()
			if err != nil {
				t.Fatal(err)
			}
			data := make([]byte, 512)
			if _, err = lease.ReadAt(data, 512); err != nil || !bytes.Equal(data, modified) {
				t.Fatalf("channel reopen lost changes: %v", err)
			}
			if _, err = prepared.Open(); err == nil {
				t.Fatal("concurrent lease accepted")
			}
			if _, err = lease.WriteAt([]byte{1, 2}, info.VirtualSize-1); !errors.Is(err, io.ErrShortWrite) {
				t.Fatalf("out-of-range write: %v", err)
			}
			if err = lease.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err = lease.ReadAt(data, 0); !errors.Is(err, os.ErrClosed) {
				t.Fatalf("closed lease read: %v", err)
			}
			if digest, err := image.Digest(ctx, source); err != nil || digest != info.SHA256 {
				t.Fatalf("source changed: %v", err)
			}
			if err := prepared.VerifySource(ctx); err != nil {
				t.Fatal(err)
			}
			if err = prepared.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err = os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("temporary disk not removed: %v", err)
			}
		})
	}
}

func TestPreparedRawDiskVerifiesSourceAfterClose(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img is unavailable")
	}
	ctx := context.Background()
	root := t.TempDir()
	source := filepath.Join(root, "source.raw")
	if err := os.WriteFile(source, make([]byte, 4096), 0600); err != nil {
		t.Fatal(err)
	}
	info, err := image.Inspect(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	disk, err := PrepareRawDisk(ctx, info, root)
	if err != nil {
		t.Fatal(err)
	}
	if err := disk.Close(); err != nil {
		t.Fatal(err)
	}
	if err := disk.VerifySource(ctx); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, bytes.Repeat([]byte{1}, 4096), 0600); err != nil {
		t.Fatal(err)
	}
	if err := disk.VerifySource(ctx); err == nil {
		t.Fatal("changed source not detected")
	}
}

func TestPrepareRawDiskRejectsChangedAndBackingSources(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img is unavailable")
	}
	ctx := context.Background()
	root := t.TempDir()
	raw := filepath.Join(root, "source.raw")
	if err := os.WriteFile(raw, make([]byte, 4096), 0600); err != nil {
		t.Fatal(err)
	}
	info, err := image.Inspect(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := PrepareRawDisk(canceled, info, root); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled preparation: %v", err)
	}
	if err = os.WriteFile(raw, bytes.Repeat([]byte{1}, 4096), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = PrepareRawDisk(ctx, info, root); err == nil {
		t.Fatal("changed source accepted")
	}
	backing := filepath.Join(root, "backing.qcow2")
	if out, err := exec.CommandContext(ctx, "qemu-img", "create", "-f", "qcow2", "-F", "raw", "-b", raw, "--", backing).CombinedOutput(); err != nil {
		t.Fatalf("create backing image: %v %s", err, out)
	}
	digest, err := image.Digest(ctx, backing)
	if err != nil {
		t.Fatal(err)
	}
	fake := image.Info{Path: backing, Format: "qcow2", VirtualSize: 4096, SHA256: digest}
	if _, err = PrepareRawDisk(ctx, fake, root); err == nil {
		t.Fatal("image with external backing accepted")
	}
}

// A runner-owned raw disk may carry a guest-written image header. Once it has
// been inspected as raw, preparation must keep treating it as raw instead of
// re-probing it into another format.
func TestPrepareRawDiskKeepsInspectedRawFormatDespiteGuestHeader(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img is unavailable")
	}
	ctx := context.Background()
	root := t.TempDir()
	header := filepath.Join(root, "header.qcow2")
	if out, err := exec.CommandContext(ctx, "qemu-img", "create", "-f", "qcow2", "--", header, "64G").CombinedOutput(); err != nil {
		t.Fatalf("create qcow2 header: %v %s", err, out)
	}
	content, err := os.ReadFile(header)
	if err != nil {
		t.Fatal(err)
	}
	disk := make([]byte, 1<<20)
	copy(disk, content)
	raw := filepath.Join(root, "boot-1.raw")
	if err := os.WriteFile(raw, disk, 0600); err != nil {
		t.Fatal(err)
	}
	info, err := image.InspectFormat(ctx, raw, "raw")
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := PrepareRawDisk(ctx, info, root)
	if err != nil {
		t.Fatalf("prepare runner-owned raw disk: %v", err)
	}
	defer prepared.Close()
	if prepared.capacity != int64(len(disk)) {
		t.Fatalf("prepared capacity %d, want %d (guest header must not select qcow2)", prepared.capacity, len(disk))
	}
	got, err := os.ReadFile(prepared.path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[:len(content)], content) {
		t.Fatal("prepared disk does not preserve the raw guest bytes")
	}
}

func TestPrepareUnalignedRawDiskPadsVirtualSector(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img is unavailable")
	}
	ctx := context.Background()
	root := t.TempDir()
	path := filepath.Join(root, "unaligned.raw")
	original := bytes.Repeat([]byte{0xa5}, 1234)
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	info, err := image.Inspect(ctx, path)
	if err != nil || info.VirtualSize != 1536 {
		t.Fatalf("inspect: %+v %v", info, err)
	}
	disk, err := PrepareRawDisk(ctx, info, root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = disk.Close() })
	lease, err := disk.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	data := make([]byte, info.VirtualSize)
	if _, err := lease.ReadAt(data, 0); err != nil || !bytes.Equal(data[:len(original)], original) || !bytes.Equal(data[len(original):], make([]byte, len(data)-len(original))) {
		t.Fatalf("incorrect padded disk: %v", err)
	}
	if err := disk.VerifySource(ctx); err != nil {
		t.Fatal(err)
	}
}

// Set POUF_STOR_IMAGE to exercise a real, unmodified boot image. The runner
// compares the complete virtual disk before writing only to the private copy.
func TestPreparedRawDiskBootImage(t *testing.T) {
	source := os.Getenv("POUF_STOR_IMAGE")
	if source == "" {
		t.Skip("set POUF_STOR_IMAGE to an inspected boot image")
	}
	exercisePreparedRawDiskBootImage(t, source, os.Getenv("POUF_STOR_SYNIC") == "1")
}

func TestPreparedRawDiskThroughSynIC(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img is unavailable")
	}
	data := make([]byte, 1<<20)
	for i := 0; i < 512; i++ {
		data[i] = byte(i)
	}
	data[510], data[511] = 0x55, 0xaa
	source := filepath.Join(t.TempDir(), "disk.raw")
	if err := os.WriteFile(source, data, 0600); err != nil {
		t.Fatal(err)
	}
	exercisePreparedRawDiskBootImage(t, source, true)
}

func exercisePreparedRawDiskBootImage(t *testing.T, source string, useSynIC bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	info, err := image.Inspect(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := PrepareRawDisk(ctx, info, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	if out, err := exec.CommandContext(ctx, "qemu-img", "compare", "-f", "raw", "-F", info.Format, "--", prepared.path, info.Path).CombinedOutput(); err != nil {
		t.Fatalf("converted image differs: %v %s", err, out)
	}
	expected := make([]byte, 512)
	if _, err = prepared.file.ReadAt(expected, 0); err != nil {
		t.Fatal(err)
	}
	var a storageAdapter
	var m *testRAM
	var injector *storageInjector
	if useSynIC {
		a, m, injector = storageSynICFixture(t, prepared.Open)
	} else {
		a, m, _ = storageFixtureWithFactory(t, prepared.Open)
	}
	controlInterrupts := 0
	if injector != nil {
		controlInterrupts = injector.count
	}
	for i, op := range []uint32{OpBegin, OpVersion, OpProperties, OpEnd} {
		p := request(op)
		if op == OpVersion {
			le.PutUint16(p[12:], ProtocolVersion)
		}
		guestPacket(t, m, uint64(i+1), p, false)
		tick(t, a)
		if out := guestCompletion(t, m, uint64(i+1)); le.Uint32(out[8:]) != 0 {
			t.Fatalf("init %x", out)
		}
	}
	guestPacket(t, m, 5, srb([]byte{0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0}, DataRead, 512), true)
	if injector != nil {
		if status, err := a.SignalEvent(1, 0x1002); status != vmbus.Success || err != nil {
			t.Fatalf("storage channel signal: %d %v", status, err)
		}
	}
	tick(t, a)
	out := guestCompletion(t, m, 5)
	if out[14] != 1 || !bytes.Equal(m.data[20*vmbus.PageSize+vmbus.PageSize-128:21*vmbus.PageSize], expected[:128]) || !bytes.Equal(m.data[30*vmbus.PageSize:30*vmbus.PageSize+384], expected[128:]) {
		t.Fatal("boot sector read mismatch")
	}
	changed := append([]byte(nil), expected...)
	changed[0] ^= 0xff
	m.Write(20*vmbus.PageSize+vmbus.PageSize-128, changed[:128])
	m.Write(30*vmbus.PageSize, changed[128:])
	guestPacket(t, m, 6, srb([]byte{0x2a, 0, 0, 0, 0, 0, 0, 0, 1, 0}, DataWrite, 512), true)
	tick(t, a)
	if out = guestCompletion(t, m, 6); out[14] != 1 {
		t.Fatal("private boot sector write failed")
	}
	if injector != nil {
		flags, err := m.Load32(storageEventPage + 2*256)
		if err != nil || flags&(1<<2) == 0 || injector.count <= controlInterrupts {
			t.Fatalf("missing storage event/interrupt: flags=%#x interrupts=%d error=%v", flags, injector.count, err)
		}
	}
	postMsg(t, a, controlMsg(7, 2))
	if _, err = a.Reset(); err != nil {
		t.Fatal(err)
	}
	if err = prepared.VerifySource(ctx); err != nil {
		t.Fatal(err)
	}
	t.Logf("%s image matched a full virtual-disk comparison; source unchanged after SCSI read/write", info.Format)
}

func TestDiscardProbeChecksReadbackAndCleansUp(t *testing.T) {
	for _, tc := range []struct {
		name  string
		punch func(*os.File, int64, int64) error
		want  bool
	}{
		{"unchanged", func(_ *os.File, _, _ int64) error { return nil }, false},
		{"collateral", func(f *os.File, off, size int64) error { _, err := f.WriteAt(make([]byte, size+1), off-1); return err }, false},
		{"correct", func(f *os.File, off, size int64) error { _, err := f.WriteAt(make([]byte, size), off); return err }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			got, err := probeDiscardWith(dir, tc.punch)
			if err != nil || got != tc.want {
				t.Fatalf("discard capability: got %v, want %v: %v", got, tc.want, err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 0 {
				t.Fatalf("probe file left behind: %v: %v", entries, err)
			}
		})
	}
}

func TestEmptyRawDiskLifecycle(t *testing.T) {
	root := t.TempDir()
	if _, err := NewEmptyRawDisk(root, 513); err == nil {
		t.Fatal("accepted unaligned capacity")
	}
	disk, err := NewEmptyRawDisk(root, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	path := disk.path
	backend, err := disk.Open()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := disk.Open(); err == nil {
		t.Fatal("accepted concurrent lease")
	}
	if err := disk.Close(); err == nil {
		t.Fatal("closed while leased")
	}
	data := make([]byte, 512)
	if _, err := backend.ReadAt(data, 0); err != nil || !bytes.Equal(data, make([]byte, 512)) {
		t.Fatalf("new disk not zeroed: %v", err)
	}
	data[0] = 42
	if _, err := backend.WriteAt(data, 0); err != nil {
		t.Fatal(err)
	}
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}
	backend, err = disk.Open()
	if err != nil {
		t.Fatal(err)
	}
	data[0] = 0
	if _, err := backend.ReadAt(data, 0); err != nil || data[0] != 42 {
		t.Fatalf("data did not persist across leases: %v", err)
	}
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}
	if err := disk.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("disk was not removed: %v", err)
	}
}

func TestEmptyRawDiskDiscard(t *testing.T) {
	disk, err := NewEmptyRawDisk(t.TempDir(), 16384)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	backend, err := disk.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	discarder, ok := backend.(Discarder)
	if !ok || !discarder.DiscardSupported() {
		t.Skip("backing filesystem does not support hole punching")
	}
	payload := bytes.Repeat([]byte{0xa5}, 16384)
	if _, err := backend.WriteAt(payload, 0); err != nil {
		t.Fatal(err)
	}
	if err := discarder.Discard(4096, 8192); err != nil {
		t.Fatal(err)
	}
	actual := make([]byte, len(payload))
	if _, err := backend.ReadAt(actual, 0); err != nil {
		t.Fatal(err)
	}
	clear(payload[4096:12288])
	if !bytes.Equal(actual, payload) {
		t.Fatal("discard affected the wrong bytes or did not read as zero")
	}
	for _, rng := range [][2]int64{{-512, 512}, {0, 0}, {1, 512}, {0, 513}, {16384, 512}} {
		if err := discarder.Discard(rng[0], rng[1]); err == nil {
			t.Fatalf("accepted invalid discard %v", rng)
		}
	}
}

func TestPreparedRawDiskDiscardPreservesSource(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img is unavailable")
	}
	ctx := context.Background()
	root := t.TempDir()
	source := filepath.Join(root, "source.raw")
	original := bytes.Repeat([]byte{0xa5}, 16384)
	if err := os.WriteFile(source, original, 0600); err != nil {
		t.Fatal(err)
	}
	info, err := image.Inspect(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	disk, err := PrepareRawDisk(ctx, info, root)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	backend, err := disk.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	discarder, ok := backend.(Discarder)
	if !ok || !discarder.DiscardSupported() {
		t.Skip("backing filesystem does not support hole punching")
	}
	before := make([]byte, len(original))
	if _, err := backend.ReadAt(before, 0); err != nil || !bytes.Equal(before, original) {
		t.Fatalf("capability probe changed the converted image: %v", err)
	}
	if err := discarder.Discard(4096, 8192); err != nil {
		t.Fatal(err)
	}
	readback := make([]byte, len(original))
	if _, err := backend.ReadAt(readback, 0); err != nil {
		t.Fatal(err)
	}
	want := bytes.Clone(original)
	clear(want[4096:12288])
	if !bytes.Equal(readback, want) {
		t.Fatal("discard affected unexpected bytes")
	}
	if err := disk.VerifySource(ctx); err != nil {
		t.Fatal(err)
	}
	actualSource, err := os.ReadFile(source)
	if err != nil || !bytes.Equal(actualSource, original) {
		t.Fatalf("discard changed source image: %v", err)
	}
}
