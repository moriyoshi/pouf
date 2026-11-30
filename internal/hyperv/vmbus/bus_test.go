// SPDX-License-Identifier: MIT OR Apache-2.0

package vmbus

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"testing"
)

// This fake has its own RAM boundary checks and atomic access contract; no GPA
// is ever used as an address in the test process.
type ram struct {
	mu        sync.Mutex
	data      []byte
	failWrite bool
	mutate    bool
}

func (m *ram) Validate(gpa, size uint64) error {
	if gpa > uint64(len(m.data)) || size > uint64(len(m.data))-gpa {
		return fmt.Errorf("not guest RAM: %#x+%d", gpa, size)
	}
	return nil
}
func (m *ram) Read(gpa uint64, dst []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.Validate(gpa, uint64(len(dst))); err != nil {
		return err
	}
	copy(dst, m.data[gpa:gpa+uint64(len(dst))])
	if m.mutate && len(dst) > 16 {
		dst[4] ^= 1
	}
	return nil
}
func (m *ram) Write(gpa uint64, src []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failWrite {
		return errors.New("injected RAM failure")
	}
	if err := m.Validate(gpa, uint64(len(src))); err != nil {
		return err
	}
	copy(m.data[gpa:gpa+uint64(len(src))], src)
	return nil
}
func (m *ram) Load32(gpa uint64) (uint32, error) {
	var raw [4]byte
	if gpa%4 != 0 {
		return 0, errors.New("unaligned load")
	}
	err := m.Read(gpa, raw[:])
	return binary.LittleEndian.Uint32(raw[:]), err
}
func (m *ram) Store32(gpa uint64, value uint32) error {
	if gpa%4 != 0 {
		return errors.New("unaligned store")
	}
	var raw [4]byte
	binary.LittleEndian.PutUint32(raw[:], value)
	return m.Write(gpa, raw[:])
}
func fixture(t testing.TB, offers int) (*Bus, *ram) {
	t.Helper()
	m := &ram{data: make([]byte, 8*1024*1024)}
	typ, err := ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	list := []Offer{}
	for i := range offers {
		instance := typ
		instance[15] = byte(i + 1)
		list = append(list, Offer{Type: typ, Instance: instance})
	}
	b, err := New(Config{Memory: m, VPCount: 2, Offers: list})
	if err != nil {
		t.Fatal(err)
	}
	return b, m
}

// These encoders express guest input independently of the implementation.
func control(kind uint32, fields ...uint32) []byte {
	raw := make([]byte, 8+4*len(fields))
	binary.LittleEndian.PutUint32(raw, kind)
	for i, value := range fields {
		binary.LittleEndian.PutUint32(raw[8+4*i:], value)
	}
	return raw
}
func call(connection uint32, payload []byte) []byte {
	raw := make([]byte, 256)
	binary.LittleEndian.PutUint32(raw, connection)
	binary.LittleEndian.PutUint32(raw[8:], 1)
	binary.LittleEndian.PutUint32(raw[12:], uint32(len(payload)))
	copy(raw[16:], payload)
	return raw
}
func contact(version, vp uint32) []byte {
	// Three different 4 KiB RAM pages, or msg_sint for >=5.0.
	p := control(14, version, vp, 0x1000, 0, 0x2000, 0, 0x3000, 0)
	if version >= 5<<16 {
		binary.LittleEndian.PutUint64(p[16:], 2)
	}
	return p
}
func post(t testing.TB, b *Bus, p []byte) []Message {
	t.Helper()
	result, status := b.PostMessage(call(1, p))
	if status != Success {
		t.Fatalf("message %d: hypercall status %d", binary.LittleEndian.Uint32(p), status)
	}
	return result
}
func connect(t testing.TB, b *Bus) {
	t.Helper()
	post(t, b, contact(3<<16, 0))
	post(t, b, control(3))
}
func gpadl(id, handle uint32, pages []uint64, total int) []byte {
	p := make([]byte, 28+len(pages)*8)
	binary.LittleEndian.PutUint32(p, 8)
	binary.LittleEndian.PutUint32(p[8:], id)
	binary.LittleEndian.PutUint32(p[12:], handle)
	binary.LittleEndian.PutUint16(p[16:], uint16(8+total*8))
	binary.LittleEndian.PutUint16(p[18:], 1)
	binary.LittleEndian.PutUint32(p[20:], uint32(total*4096))
	for i, pfn := range pages {
		binary.LittleEndian.PutUint64(p[28+8*i:], pfn)
	}
	return p
}
func open(id, handle, vp, split uint32) []byte {
	p := make([]byte, 148)
	binary.LittleEndian.PutUint32(p, 5)
	binary.LittleEndian.PutUint32(p[8:], id)
	binary.LittleEndian.PutUint32(p[12:], 42)
	binary.LittleEndian.PutUint32(p[16:], handle)
	binary.LittleEndian.PutUint32(p[20:], vp)
	binary.LittleEndian.PutUint32(p[24:], split)
	return p
}
func createOpen(t testing.TB, b *Bus) {
	t.Helper()
	connect(t, b)
	post(t, b, gpadl(1, 100, []uint64{4, 8, 6, 10}, 4))
	out := post(t, b, open(1, 100, 1, 2))
	if len(out) != 1 || binary.LittleEndian.Uint32(out[0].Payload[16:]) != 0 {
		t.Fatal("channel did not open")
	}
}
func TestLinuxWireNegotiationAndOffers(t *testing.T) {
	b, _ := fixture(t, 1)
	// Linux tries newer versions using connection 4, then 4.x and 3.0 on 1.
	for _, version := range []uint32{5<<16 | 3, 5 << 16, 4<<16 | 1} {
		conn := uint32(1)
		if version >= 5<<16 {
			conn = 4
		}
		out, status := b.PostMessage(call(conn, contact(version, 0)))
		if status != Success || len(out) != 1 || out[0].Payload[8] != 0 || b.Snapshot().Connected {
			t.Fatalf("newer version advertised: %x %v %d", version, out, status)
		}
	}
	out := post(t, b, contact(3<<16, 1))
	golden, _ := hex.DecodeString("0f000000000000000100000000000000")
	if len(out) != 1 || !bytes.Equal(out[0].Payload, golden) || out[0].VP != 1 || out[0].SINT != 2 || out[0].Type != 1 {
		t.Fatalf("version response: %+v", out)
	}
	out = post(t, b, control(3))
	if len(out) != 2 {
		t.Fatalf("offer batch: %v", out)
	}
	offer := out[0].Payload
	guid, _ := hex.DecodeString("67452301ab89efcd0123456789abcdef")
	if len(offer) != 196 || !bytes.Equal(offer[8:24], guid) || binary.LittleEndian.Uint16(offer[56:]) != 4 || binary.LittleEndian.Uint32(offer[184:]) != 1 || offer[189] != 0 || binary.LittleEndian.Uint16(offer[190:]) != 1 || binary.LittleEndian.Uint32(offer[192:]) != 0x1001 {
		t.Fatalf("Linux offer layout: %x", offer)
	}
	delivered, _ := hex.DecodeString("0400000000000000")
	if !bytes.Equal(out[1].Payload, delivered) {
		t.Fatal("missing offers-complete")
	}
	if again := post(t, b, control(3)); len(again) != 1 {
		t.Fatal("duplicate offers")
	}
	if s := b.Snapshot(); !s.Connected || s.Version != 3<<16 || s.Channels != 1 {
		t.Fatalf("%+v", s)
	}
}
func TestGPADLFragmentationAndLifecycle(t *testing.T) {
	b, _ := fixture(t, 1)
	connect(t, b)
	// Linux's header fits 26 PFNs; body messages carry the remaining PFNs.
	pfns := make([]uint64, 40)
	for i := range pfns {
		pfns[i] = uint64(i + 4)
	}
	if out := post(t, b, gpadl(1, 100, pfns[:26], 40)); len(out) != 0 {
		t.Fatal("partial GPADL acknowledged")
	}
	if s := b.Snapshot(); s.ReservedPages != 40 || s.GPADLs != 1 {
		t.Fatalf("%+v", s)
	}
	early := post(t, b, open(1, 100, 1, 20))
	if binary.LittleEndian.Uint32(early[0].Payload[16:]) == 0 {
		t.Fatal("incomplete GPADL opened")
	}
	body := control(9, 0, 100)
	for _, pfn := range pfns[26:] {
		body = binary.LittleEndian.AppendUint64(body, pfn)
	}
	out := post(t, b, body)
	golden, _ := hex.DecodeString("0a00000000000000010000006400000000000000")
	if len(out) != 1 || !bytes.Equal(out[0].Payload, golden) {
		t.Fatalf("created response: %v", out)
	}
	post(t, b, open(1, 100, 1, 20))
	if s := b.Snapshot(); s.OpenChannels != 1 {
		t.Fatal(s)
	}
	if _, status := b.PostMessage(call(1, control(11, 1, 100))); status == Success {
		t.Fatal("active rings torn down")
	}
	if id, status := b.SignalEvent(0x1001); status != Success || id != 1 {
		t.Fatal(id, status)
	}
	post(t, b, control(7, 1))
	if _, status := b.SignalEvent(0x1001); status != InvalidConnectionID {
		t.Fatal("closed event port accepted")
	}
	out = post(t, b, control(11, 1, 100))
	golden, _ = hex.DecodeString("0c0000000000000064000000")
	if len(out) != 1 || !bytes.Equal(out[0].Payload, golden) || b.Snapshot().ReservedPages != 0 {
		t.Fatal("mapping leaked on teardown")
	}
	post(t, b, control(13, 1))
	out = post(t, b, control(16))
	if len(out) != 1 || binary.LittleEndian.Uint32(out[0].Payload) != 17 || b.Snapshot().Connected || b.Snapshot().GPADLs != 0 {
		t.Fatal("unload did not reset")
	}
	connect(t, b)
}
func TestInvalidHypercallAndControlInputs(t *testing.T) {
	cases := []struct {
		name   string
		change func([]byte) []byte
		want   Status
	}{
		{"truncated", func(p []byte) []byte { return p[:255] }, InvalidHypercallInput},
		{"connection-reserved", func(p []byte) []byte { p[3] = 1; return p }, InvalidHypercallInput},
		{"reserved", func(p []byte) []byte { p[4] = 1; return p }, InvalidHypercallInput},
		{"type", func(p []byte) []byte { p[8] = 0; return p }, InvalidHypercallInput},
		{"oversized", func(p []byte) []byte { binary.LittleEndian.PutUint32(p[12:], 241); return p }, InvalidHypercallInput},
		{"padding", func(p []byte) []byte { p[20] = 1; return p }, InvalidParameter},
		{"connection", func(p []byte) []byte { p[0] = 5; return p }, InvalidConnectionID},
		{"bad-vp", func(p []byte) []byte { binary.LittleEndian.PutUint32(p[28:], 2); return p }, InvalidParameter},
		{"unaligned-ram", func(p []byte) []byte { p[32] = 1; return p }, InvalidParameter},
		{"mmio", func(p []byte) []byte { binary.LittleEndian.PutUint64(p[32:], 0x100000000); return p }, InvalidParameter},
		{"aliased-contact-pages", func(p []byte) []byte { copy(p[40:48], p[32:40]); return p }, InvalidParameter},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, _ := fixture(t, 1)
			p := tc.change(call(1, contact(3<<16, 0)))
			out, status := b.PostMessage(p)
			if status != tc.want || len(out) != 0 || b.Snapshot().Connected {
				t.Fatalf("status %d, output %v", status, out)
			}
		})
	}
	b, _ := fixture(t, 1)
	for _, p := range [][]byte{control(3), control(5), control(8), control(16)} {
		if _, status := b.PostMessage(call(1, p)); status == Success {
			t.Fatal("pre-contact message accepted")
		}
	}
	connect(t, b)
	for _, p := range [][]byte{control(99), control(3, 0), control(7, 0), control(11, 1, 999), control(13, 999)} {
		if _, status := b.PostMessage(call(1, p)); status == Success {
			t.Fatal("invalid state/message accepted")
		}
	}
	for input, want := range map[uint64]Status{0x1001: InvalidConnectionID, 1 << 48: InvalidHypercallInput, 1<<32 | 0x1001: InvalidPortID, 1<<24 | 0x1001: InvalidHypercallInput} {
		if _, status := b.SignalEvent(input); status != want {
			t.Fatalf("%x: %d != %d", input, status, want)
		}
	}
}
func TestGPADLRejectsBadPFNsAndPreservesPartialState(t *testing.T) {
	cases := []struct {
		name   string
		change func([]byte)
	}{
		{"too-many-ranges", func(p []byte) { binary.LittleEndian.PutUint16(p[18:], 3) }},
		{"byte-offset", func(p []byte) { binary.LittleEndian.PutUint32(p[24:], 1) }},
		{"invalid-byte-offset", func(p []byte) { binary.LittleEndian.PutUint32(p[24:], PageSize) }},
		{"bad-length", func(p []byte) { binary.LittleEndian.PutUint16(p[16:], 5) }},
		{"too-many-pages", func(p []byte) { binary.LittleEndian.PutUint32(p[20:], 4096*513) }},
		{"duplicate-page", func(p []byte) { copy(p[36:44], p[28:36]) }},
		{"overflow-pfn", func(p []byte) { binary.LittleEndian.PutUint64(p[28:], ^uint64(0)) }},
		{"mmio-pfn", func(p []byte) { binary.LittleEndian.PutUint64(p[28:], 0x100000) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, _ := fixture(t, 1)
			connect(t, b)
			p := gpadl(1, 100, []uint64{4, 5}, 4)
			tc.change(p)
			if _, status := b.PostMessage(call(1, p)); status == Success || b.Snapshot().ReservedPages != 0 {
				t.Fatal("bad mapping retained")
			}
		})
	}
	b, _ := fixture(t, 2)
	connect(t, b)
	post(t, b, gpadl(1, 100, []uint64{4, 5}, 4))
	for _, body := range [][]byte{
		control(9, 0, 999, 6, 0), control(9, 1, 100, 6, 0),
		control(9, 0, 100, 5, 0), control(9, 0, 100, 6, 0, 6, 0),
	} {
		if _, status := b.PostMessage(call(1, body)); status == Success {
			t.Fatal("bad body accepted")
		}
		if len(b.maps[100].pages) != 2 {
			t.Fatal("bad body mutated partial state")
		}
	}
	// A different channel cannot borrow or destroy this mapping.
	out := post(t, b, open(2, 100, 0, 2))
	if binary.LittleEndian.Uint32(out[0].Payload[16:]) == 0 {
		t.Fatal("cross-channel mapping opened")
	}
	if _, status := b.PostMessage(call(1, control(11, 2, 100))); status == Success {
		t.Fatal("cross-channel teardown")
	}
	post(t, b, control(11, 1, 100)) // Cancelling incomplete GPADLs releases the reservation.
	if b.Snapshot().ReservedPages != 0 {
		t.Fatal("partial reservation leaked")
	}
}
func TestPartialGPADLQuotasAndReset(t *testing.T) {
	b, _ := fixture(t, 1)
	connect(t, b)
	// The quota counts the entire advertised mapping, even before body messages.
	for i := range MaxTotalPages / MaxGPADLPages {
		post(t, b, gpadl(1, uint32(i+1), []uint64{4}, MaxGPADLPages))
	}
	if _, status := b.PostMessage(call(1, gpadl(1, 99, []uint64{4}, 1))); status != InsufficientMemory {
		t.Fatal("partial GPADLs bypassed page quota")
	}
	b.Reset()
	if s := b.Snapshot(); s.GPADLs != 0 || s.ReservedPages != 0 || s.Connected {
		t.Fatalf("reset leaked state: %+v", s)
	}
	connect(t, b)
	for i := range MaxGPADLs {
		post(t, b, gpadl(1, uint32(i+1), []uint64{4}, 1))
	}
	if _, status := b.PostMessage(call(1, gpadl(1, 99, []uint64{4}, 1))); status != InsufficientMemory {
		t.Fatal("mapping quota exceeded")
	}
}
func TestRescindQuiescesChannelUntilGuestTeardown(t *testing.T) {
	b, _ := fixture(t, 1)
	createOpen(t, b)
	out, err := b.Rescind(1)
	if err != nil || len(out) != 1 || binary.LittleEndian.Uint32(out[0].Payload) != 2 {
		t.Fatal(err, out)
	}
	if _, err = b.Send(1, Packet{Type: 6}); !errors.Is(err, ErrClosed) {
		t.Fatal("rescinded VSP still sends")
	}
	if _, _, err = b.Receive(1); !errors.Is(err, ErrClosed) {
		t.Fatal("rescinded VSP still receives")
	}
	if _, status := b.SignalEvent(0x1001); status == Success {
		t.Fatal("rescinded event port active")
	}
	post(t, b, control(7, 1))
	post(t, b, control(11, 1, 100))
	post(t, b, control(13, 1))
	if b.Snapshot().GPADLs != 0 {
		t.Fatal("rescind leaked mappings")
	}
}
func TestConcurrentPartitionIsolation(t *testing.T) {
	a, _ := fixture(t, 1)
	b, _ := fixture(t, 1)
	createOpen(t, a)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				a.Snapshot()
				b.Snapshot()
				if _, status := a.SignalEvent(0x1001); status != Success {
					t.Error("active channel rejected")
				}
				if _, status := b.SignalEvent(0x1001); status != InvalidConnectionID {
					t.Error("partition state leaked")
				}
			}
		})
	}
	wg.Wait()
	a.Reset()
	if b.Snapshot().Connected {
		t.Fatal("partition reset leaked")
	}
}
func TestGUIDWireOrder(t *testing.T) {
	text := "57164f39-9115-4e78-ab55-382f3bd5422d"
	g, err := ParseGUID(text)
	if err != nil || g.String() != text {
		t.Fatal(g, err)
	}
	if hex.EncodeToString(g[:]) != "394f16571591784eab55382f3bd5422d" {
		t.Fatalf("GUID endian mismatch: %x", g[:])
	}
	for _, value := range []string{"", "57164f3991154e78ab55382f3bd5422d", "zzzzzzzz-9115-4e78-ab55-382f3bd5422d", "57164f39_9115-4e78-ab55-382f3bd5422d", "57164f39-9115-4e78-ab55-382f3bd54--d"} {
		if _, err := ParseGUID(value); err == nil {
			t.Fatalf("invalid GUID %q accepted", value)
		}
	}
}

func TestOpenChannelInfoAndInvalidOpenRequests(t *testing.T) {
	b, _ := fixture(t, 2)
	connect(t, b)
	post(t, b, gpadl(1, 100, []uint64{4, 5, 6, 7}, 4))
	for _, req := range [][]byte{open(1, 100, 2, 2), open(1, 100, 0, 1), open(1, 100, 0, 3), open(1, 999, 0, 2), open(0, 100, 0, 2)} {
		out := post(t, b, req)
		if len(out) != 1 || binary.LittleEndian.Uint32(out[0].Payload[16:]) == 0 || b.Snapshot().OpenChannels != 0 {
			t.Fatal("invalid open accepted")
		}
	}
	req := open(1, 100, 1, 2)
	copy(req[28:], []byte("device-open-parameters"))
	out := post(t, b, req)
	if binary.LittleEndian.Uint32(out[0].Payload[16:]) != 0 {
		t.Fatal("valid open rejected")
	}
	info, err := b.Channel(1)
	if err != nil || !info.Open || info.ConnectionID != 0x1001 || info.TargetVP != 1 || info.OpenID != 42 || string(info.UserData[:22]) != "device-open-parameters" {
		t.Fatalf("missing VSP open state: %+v %v", info, err)
	}
	info.UserData[0] = 'X'
	req[28] = 'Y'
	again, _ := b.Channel(1)
	if again.UserData[0] != 'd' {
		t.Fatal("open parameters alias caller memory")
	}
	duplicate := post(t, b, open(1, 100, 0, 2))
	if binary.LittleEndian.Uint32(duplicate[0].Payload[16:]) == 0 {
		t.Fatal("duplicate open succeeded")
	}
	again, _ = b.Channel(1)
	if again.TargetVP != 1 {
		t.Fatal("rejected open changed event routing")
	}
}

func TestExtendedContactFallsBackWithoutConnecting(t *testing.T) {
	b, _ := fixture(t, 1)
	// VMBus 6 can include a 16-byte client ID. Later versions can append
	// fields; reject the version rather than timing out before fallback.
	for _, size := range []int{40, 56, 64, MaxPayload} {
		p := make([]byte, size)
		copy(p, contact(6<<16, 1))
		for i := 40; i < len(p); i++ {
			p[i] = byte(i)
		}
		out, status := b.PostMessage(call(4, p))
		if status != Success || len(out) != 1 || out[0].VP != 1 || out[0].SINT != MessageSINT ||
			!bytes.Equal(out[0].Payload, message(VersionResponse, 16)) || b.Snapshot().Connected {
			t.Fatalf("length %d: response=%+v status=%d state=%+v", size, out, status, b.Snapshot())
		}
	}
	for _, size := range []int{0, 39, 41, 48, 55} {
		p := make([]byte, size)
		copy(p, contact(6<<16, 0))
		if _, status := b.PostMessage(call(4, p)); status != InvalidParameter {
			t.Fatalf("malformed length %d accepted: %d", size, status)
		}
	}
	old := append(contact(3<<16, 0), make([]byte, 16)...)
	if _, status := b.PostMessage(call(1, old)); status != InvalidParameter {
		t.Fatalf("extended 3.0 contact accepted: %d", status)
	}
	p := append(contact(6<<16, 0), make([]byte, 16)...)
	if response, status := b.PostMessage(call(1, p)); status != Success || len(response) != 1 || response[0].SINT != MessageSINT || response[0].Payload[8] != 0 {
		t.Fatalf("modern contact on primary connection: response=%+v status=%d", response, status)
	}
	p[16] = 7
	if response, status := b.PostMessage(call(4, p)); status != Success || len(response) != 1 || response[0].SINT != 7 {
		t.Fatalf("multiclient SINT routing: response=%+v status=%d", response, status)
	}
	p[16] = 16
	if _, status := b.PostMessage(call(4, p)); status != InvalidParameter {
		t.Fatalf("invalid SINT accepted: %d", status)
	}
	p[16], p[17] = 2, 1
	if _, status := b.PostMessage(call(4, p)); status != InvalidParameter {
		t.Fatalf("unsupported VTL accepted: %d", status)
	}
	out := post(t, b, contact(3<<16, 0))
	if len(out) != 1 || out[0].Payload[8] != 1 || !b.Snapshot().Connected {
		t.Fatalf("3.0 retry failed: %+v", out)
	}
	if _, status := b.PostMessage(call(4, p)); status != InvalidParameter {
		t.Fatalf("connected guest renegotiated: %d", status)
	}
}

func TestContactWithoutMonitorPages(t *testing.T) {
	b, _ := fixture(t, 1)
	p := control(InitiateContact, Version, 0, 0, 0, 0, 0, 0, 0)
	out, status := b.PostMessage(call(ControlConnectionID, p))
	if status != Success || len(out) != 1 || out[0].Payload[8] != 1 || !b.Snapshot().Connected {
		t.Fatalf("firmware contact: %+v %d", out, status)
	}
	b, _ = fixture(t, 1)
	binary.LittleEndian.PutUint64(p[24:], 0x1000)
	if _, status := b.PostMessage(call(ControlConnectionID, p)); status != InvalidParameter {
		t.Fatalf("unpaired monitor page accepted: %d", status)
	}
}

func TestFirmwarePaddedGPADLHeader(t *testing.T) {
	b, _ := fixture(t, 1)
	connect(t, b)
	post(t, b, control(RequestOffers))
	pages := make([]uint64, 22)
	for i := range pages {
		pages[i] = uint64(20 + i)
	}
	header := gpadl(1, 123, pages, len(pages))
	header = append(header, make([]byte, MaxPayload-len(header))...)
	out, status := b.PostMessage(call(1, header))
	if status != Success || len(out) != 1 || le.Uint32(out[0].Payload) != GPADLCreated || len(b.maps[123].pages) != 22 {
		t.Fatalf("padded GPADL: status=%d messages=%+v", status, out)
	}
}

func TestFirmwareExtendedOpenWithoutFeatures(t *testing.T) {
	b, _ := fixture(t, 1)
	connect(t, b)
	post(t, b, control(RequestOffers))
	post(t, b, gpadl(1, 100, []uint64{10, 11, 12, 13}, 4))
	request := append(open(1, 100, 0, 2), make([]byte, 8)...)
	out, status := b.PostMessage(call(1, request))
	if status != Success || len(out) != 1 || le.Uint32(out[0].Payload[16:]) != 0 {
		t.Fatalf("extended open: %d %+v", status, out)
	}
	b, _ = fixture(t, 1)
	connect(t, b)
	post(t, b, control(RequestOffers))
	request[len(request)-1] = 1
	if _, status := b.PostMessage(call(1, request)); status != InvalidParameter {
		t.Fatalf("unnegotiated extension accepted: %d", status)
	}
}

func TestFirmwarePaddedGPADLBody(t *testing.T) {
	b, _ := fixture(t, 1)
	connect(t, b)
	post(t, b, control(RequestOffers))
	pages := make([]uint64, 30)
	for i := range pages {
		pages[i] = uint64(20 + i)
	}
	header := gpadl(1, 124, pages[:26], len(pages))
	if out, status := b.PostMessage(call(1, header)); status != Success || len(out) != 0 {
		t.Fatalf("header: %d %+v", status, out)
	}
	body := control(GPADLBody, 0, 124)
	for _, pfn := range pages[26:] {
		var entry [8]byte
		le.PutUint64(entry[:], pfn)
		body = append(body, entry[:]...)
	}
	body = append(body, make([]byte, MaxPayload-len(body))...)
	out, status := b.PostMessage(call(1, body))
	if status != Success || len(out) != 1 || le.Uint32(out[0].Payload) != GPADLCreated || len(b.maps[124].pages) != 30 {
		t.Fatalf("padded body: %d %+v", status, out)
	}
}
