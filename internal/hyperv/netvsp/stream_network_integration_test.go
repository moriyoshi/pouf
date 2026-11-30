// SPDX-License-Identifier: MIT OR Apache-2.0

package netvsp

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"pouf/internal/hyperv/synic"
	"pouf/internal/hyperv/vmbus"
	"pouf/internal/network"
)

// This exercises the actual isolated network, while guest ring traffic is
// driven by a test fixture rather than an operating system or QEMU.
func TestIsolatedNetworkARPThroughNVSP(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "pouf-nvsp-net-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	socket := filepath.Join(dir, "net.sock")
	networkStack, err := network.New(ctx, network.Config{SocketPath: socket})
	if err != nil {
		t.Fatal(err)
	}
	defer networkStack.Close()
	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := NewFrameStream(conn, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	s, _, m, _ := serviceReady(t)
	s.sender = stream
	defer s.Reset()
	guestDirect(t, m, 5, oidReq(5, 0x0001010e, word(filterDirected|filterBroadcast)))
	runService(t, s)
	expectCompletion(t, m, 5, 108)
	id, _ := expectIndication(t, m, 0x80000005)
	guestAck(t, m, id)
	runService(t, s)
	mac := []byte{2, 0, 0, 0, 0, 1}
	arp := make([]byte, 42)
	copy(arp[:6], []byte{255, 255, 255, 255, 255, 255})
	copy(arp[6:12], mac)
	binary.BigEndian.PutUint16(arp[12:], 0x0806)
	binary.BigEndian.PutUint16(arp[14:], 1)
	binary.BigEndian.PutUint16(arp[16:], 0x0800)
	arp[18], arp[19] = 6, 4
	binary.BigEndian.PutUint16(arp[20:], 1)
	copy(arp[22:28], mac)
	copy(arp[28:32], []byte{10, 0, 2, 15})
	copy(arp[38:42], []byte{10, 0, 2, 2})
	rndis := msg(1, 44+len(arp))
	le.PutUint32(rndis[8:], 36)
	le.PutUint32(rndis[12:], uint32(len(arp)))
	copy(rndis[44:], arp)
	if err = m.Write(50*4096, rndis); err != nil {
		t.Fatal(err)
	}
	desc := make([]byte, 24)
	le.PutUint32(desc[4:], 1)
	le.PutUint32(desc[8:], uint32(len(rndis)))
	le.PutUint64(desc[16:], 50)
	guestSend(t, m, 9, 1, 6, desc, reqNVSP(107, 0, ^uint32(0), 0))
	runService(t, s)
	expectCompletion(t, m, 6, 108)
	var reply []byte
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		p, ok, err := stream.Receive()
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			reply = p
			break
		}
		time.Sleep(time.Millisecond)
	}
	if len(reply) < 42 || !bytes.Equal(reply[:6], mac) || binary.BigEndian.Uint16(reply[12:]) != 0x0806 || binary.BigEndian.Uint16(reply[20:]) != 2 || !bytes.Equal(reply[28:32], []byte{10, 0, 2, 2}) {
		t.Fatalf("invalid gateway ARP reply: %x", reply)
	}
	if err := s.QueueFrame(reply); err != nil {
		t.Fatal(err)
	}
	runService(t, s)
	id, packet := expectIndication(t, m, 1)
	if !bytes.Equal(packet[44:], reply) {
		t.Fatal("ARP reply corrupted on VMBus")
	}
	guestAck(t, m, id)
	runService(t, s)
	stats := networkStack.Snapshot()
	if stats.FramesReceived == 0 || stats.FramesSent == 0 {
		t.Fatalf("missing network traffic: %+v", stats)
	}
}

type adapterSink struct {
	messages []vmbus.Message
	events   []vmbus.Event
}

func (s *adapterSink) TryMessage(m vmbus.Message) (bool, error) {
	s.messages = append(s.messages, m)
	return true, nil
}
func (s *adapterSink) Signal(e vmbus.Event) error { s.events = append(s.events, e); return nil }
func (s *adapterSink) Reset(uint64) error         { return nil }

type networkAdapter interface {
	PostMessage(uint64, []byte) (vmbus.Status, error)
	SignalEvent(uint64, uint64) (vmbus.Status, error)
	Tick(uint64, time.Time) error
	Reset() (uint64, error)
}

type synicNetworkRAM struct{ *busRAM }

func (m synicNetworkRAM) Or32(gpa uint64, mask uint32) (uint32, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if gpa%4 != 0 {
		return 0, synic.ErrConfig
	}
	if err := m.Validate(gpa, 4); err != nil {
		return 0, err
	}
	old := le.Uint32(m.data[gpa:])
	le.PutUint32(m.data[gpa:], old|mask)
	return old, nil
}

type networkInjector struct{ count int }

func (i *networkInjector) Inject(vp uint32, vector uint8) (bool, error) {
	if vp != 0 || vector != 0x51 {
		return false, synic.ErrConfig
	}
	i.count++
	return true, nil
}

type synicNetworkAdapter struct {
	*synic.Partition
	ram *busRAM
}

func (a synicNetworkAdapter) PostMessage(generation uint64, input []byte) (vmbus.Status, error) {
	const inputPage = 0xe2000
	if err := a.ram.Write(inputPage, input); err != nil {
		return 0, err
	}
	return a.Hypercall(generation, 0, synic.CallPostMessage, inputPage)
}

func (a synicNetworkAdapter) SignalEvent(generation uint64, input uint64) (vmbus.Status, error) {
	return a.Hypercall(generation, 0, synic.CallSignalEvent|synic.CallFast, input)
}

func adapterPostNetwork(t *testing.T, a networkAdapter, p []byte) {
	t.Helper()
	call := make([]byte, 256)
	le.PutUint32(call, 1)
	le.PutUint32(call[8:], 1)
	le.PutUint32(call[12:], uint32(len(p)))
	copy(call[16:], p)
	if status, err := a.PostMessage(1, call); status != vmbus.Success || err != nil {
		t.Fatalf("post %d: %d %v", le.Uint32(p), status, err)
	}
}
func adapterTickNetwork(t *testing.T, a networkAdapter) {
	t.Helper()
	if err := a.Tick(1, time.Now()); err != nil {
		t.Fatal(err)
	}
}
func TestAdapterDeviceNetworkThroughIsolatedNetwork(t *testing.T) {
	for _, realSynIC := range []bool{false, true} {
		t.Run(map[bool]string{false: "adapter-sink", true: "synic-pages"}[realSynIC], func(t *testing.T) {
			for _, netbsd := range []bool{false, true} {
				t.Run(map[bool]string{false: "default", true: "netbsd-wire"}[netbsd], func(t *testing.T) { testAdapterDeviceNetwork(t, realSynIC, netbsd) })
			}
		})
	}
}

func testAdapterDeviceNetwork(t *testing.T, realSynIC, netbsd bool) {
	dir, err := os.MkdirTemp("/tmp", "pouf-nvsp-adapter-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	socket := filepath.Join(dir, "net.sock")
	networkStack, err := network.New(ctx, network.Config{SocketPath: socket})
	if err != nil {
		t.Fatal(err)
	}
	defer networkStack.Close()
	instance, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	nicID := instance
	nicID[15]++
	mac := [6]byte{0x52, 0x54, 0, 0x12, 0x34, 0x56}
	device, err := NewDevice(nicID, mac, func() (FrameBackend, error) {
		conn, err := net.Dial("unix", socket)
		if err != nil {
			return nil, err
		}
		stream, err := NewFrameStream(conn, 8)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		return stream, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	m := &busRAM{data: make([]byte, 1024*1024)}
	sink := &adapterSink{}
	var a networkAdapter
	var partition *synic.Partition
	var injector *networkInjector
	const messagePage, eventPage = 0xe0000, 0xe1000
	if realSynIC {
		injector = &networkInjector{}
		partition, err = synic.NewPartition(synic.PartitionConfig{Memory: synicNetworkRAM{m}, Injector: injector, VPCount: 1, HeartbeatInstance: instance, Devices: []vmbus.AdapterDevice{device}})
		if err != nil {
			t.Fatal(err)
		}
		for _, reg := range []struct {
			id    uint32
			value uint64
		}{{synic.MSRMessagePage, messagePage | 1}, {synic.MSREventPage, eventPage | 1}, {synic.MSRSINT0 + 2, 0x51}, {synic.MSRControl, 1}} {
			if err := partition.WriteMSR(1, 0, reg.id, reg.value); err != nil {
				t.Fatal(err)
			}
		}
		a = synicNetworkAdapter{Partition: partition, ram: m}
	} else {
		a, err = vmbus.NewAdapter(vmbus.AdapterConfig{Memory: m, VPCount: 1, HeartbeatInstance: instance, Sink: sink, Devices: []vmbus.AdapterDevice{device}})
		if err != nil {
			t.Fatal(err)
		}
	}
	defer a.Reset()
	adapterPostNetwork(t, a, busControl(14, 3<<16, 0, 0x1000, 0, 0x2000, 0, 0x3000, 0))
	adapterPostNetwork(t, a, busControl(3))
	adapterPostNetwork(t, a, mapRequest(2, 100, 4, 5, 6, 7))
	open := make([]byte, 148)
	le.PutUint32(open, 5)
	le.PutUint32(open[8:], 2)
	le.PutUint32(open[12:], 42)
	le.PutUint32(open[16:], 100)
	le.PutUint32(open[24:], 2)
	adapterPostNetwork(t, a, open)
	adapterPostNetwork(t, a, mapRequest(2, 101, 20, 21))
	adapterTickNetwork(t, a)
	if realSynIC {
		const slot = messagePage + 2*256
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
			sink.messages = append(sink.messages, vmbus.Message{Type: typ, Payload: append([]byte(nil), body[12:12+int(body[0])]...)})
			if err := m.Store32(slot, 0); err != nil {
				t.Fatal(err)
			}
			if err := partition.EOM(1, 0); err != nil {
				t.Fatal(err)
			}
		}
	}
	if len(sink.messages) < 4 || !matchesDeviceOffer(sink.messages[2].Payload, device.Offer().Type) {
		t.Fatal("synthetic NIC offer not delivered")
	}
	var controlInterrupts int
	if realSynIC {
		controlInterrupts = injector.count
		if controlInterrupts == 0 {
			t.Fatal("control messages did not inject an interrupt")
		}
		if err := m.Store32(eventPage+2*256, 0); err != nil {
			t.Fatal(err)
		}
	}
	guestInband(t, m, 1, vmbus.CompletionRequested, reqNVSP(1, NVSPVersion1, NVSPVersion1))
	adapterTickNetwork(t, a)
	expectCompletion(t, m, 1, 2)
	var flags uint16
	rxID := uint16(ReceiveBufferID)
	if netbsd {
		flags = vmbus.CompletionRequested
		rxID = 0x2409
	}
	guestInband(t, m, 2, flags, reqNVSP(100, 6, 1))
	adapterTickNetwork(t, a)
	if netbsd {
		p := guestReceive(t, m)
		if len(p) != 16 || le.Uint16(p) != vmbus.PacketCompletion || le.Uint64(p[8:]) != 2 {
			t.Fatalf("NDIS completion: %x", p)
		}
	}
	reg := reqNVSP(101, 101)
	le.PutUint16(reg[8:], rxID)
	guestInband(t, m, 3, vmbus.CompletionRequested, reg)
	adapterTickNetwork(t, a)
	expectCompletion(t, m, 3, 102)
	init := request(2, 42, 24)
	le.PutUint32(init[12:], 1)
	le.PutUint32(init[20:], 2048)
	guestDirect(t, m, 4, init)
	adapterTickNetwork(t, a)
	expectCompletion(t, m, 4, 108)
	id, _ := expectIndicationID(t, m, 0x80000002, rxID)
	guestAck(t, m, id)
	adapterTickNetwork(t, a)
	if netbsd {
		query := make([]byte, 156)
		query[0], query[1] = 0xa7, 2
		le.PutUint16(query[2:], 156)
		guestDirect(t, m, 44, oidReq(4, 0xfc01020d, query))
		adapterTickNetwork(t, a)
		expectCompletion(t, m, 44, 108)
		queryID, response := expectIndicationID(t, m, 0x80000004, rxID)
		if len(response) < 136 || le.Uint32(response[12:]) != statusSuccess || response[25] != 1 {
			t.Fatalf("NetBSD capability response: %x", response)
		}
		guestAck(t, m, queryID)
		adapterTickNetwork(t, a)
	}
	guestDirect(t, m, 5, oidReq(5, 0x0001010e, word(filterDirected|filterBroadcast)))
	adapterTickNetwork(t, a)
	expectCompletion(t, m, 5, 108)
	id, _ = expectIndicationID(t, m, 0x80000005, rxID)
	guestAck(t, m, id)
	adapterTickNetwork(t, a)
	arp := make([]byte, 42)
	copy(arp[:6], []byte{255, 255, 255, 255, 255, 255})
	copy(arp[6:12], mac[:])
	binary.BigEndian.PutUint16(arp[12:], 0x0806)
	binary.BigEndian.PutUint16(arp[14:], 1)
	binary.BigEndian.PutUint16(arp[16:], 0x0800)
	arp[18], arp[19] = 6, 4
	binary.BigEndian.PutUint16(arp[20:], 1)
	copy(arp[22:28], mac[:])
	copy(arp[28:32], []byte{10, 0, 2, 15})
	copy(arp[38:42], []byte{10, 0, 2, 2})
	// Exercise a Hyper-V transmit hash hint in the default profile. NetBSD's
	// v1 fallback does not advertise receive hashing, so use plain RNDIS.
	rndis := packetWithInfo(arp, [2]uint32{8, 0x12345678})
	if netbsd {
		rndis = msg(1, 44+len(arp))
		le.PutUint32(rndis[8:], 36)
		le.PutUint32(rndis[12:], uint32(len(arp)))
		copy(rndis[44:], arp)
	}
	if err = m.Write(50*4096, rndis); err != nil {
		t.Fatal(err)
	}
	desc := make([]byte, 24)
	le.PutUint32(desc[4:], 1)
	le.PutUint32(desc[8:], uint32(len(rndis)))
	le.PutUint64(desc[16:], 50)
	if netbsd {
		// NetBSD's transmit scatter-gather list can place the RNDIS header
		// and Ethernet payload on separate guest pages.
		headerLen := 44
		if err := m.Write(50*4096, rndis[:headerLen]); err != nil {
			t.Fatal(err)
		}
		if err := m.Write(51*4096, rndis[headerLen:]); err != nil {
			t.Fatal(err)
		}
		desc = make([]byte, 40)
		le.PutUint32(desc[4:], 2)
		le.PutUint32(desc[8:], uint32(headerLen))
		le.PutUint64(desc[16:], 50)
		le.PutUint32(desc[24:], uint32(len(rndis)-headerLen))
		le.PutUint64(desc[32:], 51)
	}
	guestSend(t, m, 9, 1, 6, desc, reqNVSP(107, 0, ^uint32(0), 0))
	if status, err := a.SignalEvent(1, 0x1002); status != vmbus.Success || err != nil {
		t.Fatalf("signal: %d %v", status, err)
	}
	adapterTickNetwork(t, a)
	expectCompletion(t, m, 6, 108)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		write, _ := m.Load32(6 * 4096)
		read, _ := m.Load32(6*4096 + 4)
		if write != read {
			break
		}
		adapterTickNetwork(t, a)
		time.Sleep(time.Millisecond)
	}
	id, packet := expectIndicationID(t, m, 1, rxID)
	reply := packet[44:]
	if len(reply) < 42 || !bytes.Equal(reply[:6], mac[:]) || binary.BigEndian.Uint16(reply[20:]) != 2 || !bytes.Equal(reply[28:32], []byte{10, 0, 2, 2}) {
		t.Fatalf("invalid gateway ARP: %x", reply)
	}
	guestAck(t, m, id)
	adapterTickNetwork(t, a)
	discover, err := dhcpv4.NewDiscovery(net.HardwareAddr(mac[:]))
	if err != nil {
		t.Fatal(err)
	}
	offer := adapterDHCPExchange(t, a, m, mac, 7, discover, rxID)
	if offer.MessageType() != dhcpv4.MessageTypeOffer || !offer.YourIPAddr.Equal(net.ParseIP(network.GuestIP)) {
		t.Fatalf("DHCP offer: %s", offer.Summary())
	}
	request, err := dhcpv4.NewRequestFromOffer(offer)
	if err != nil {
		t.Fatal(err)
	}
	ack := adapterDHCPExchange(t, a, m, mac, 8, request, rxID)
	if ack.MessageType() != dhcpv4.MessageTypeAck || !ack.YourIPAddr.Equal(net.ParseIP(network.GuestIP)) {
		t.Fatalf("DHCP acknowledgement: %s", ack.Summary())
	}
	if realSynIC {
		flags, err := m.Load32(eventPage + 2*256)
		if err != nil || flags&(1<<2) == 0 || injector.count <= controlInterrupts {
			t.Fatalf("missing SynIC event or interrupt: flags=%#x interrupts=%d err=%v", flags, injector.count, err)
		}
	} else if len(sink.events) == 0 || sink.events[len(sink.events)-1].Flag != 2 {
		t.Fatal("synthetic NIC did not signal its VMBus channel")
	}
	adapterPostNetwork(t, a, busControl(7, 2))
	adapterPostNetwork(t, a, busControl(11, 2, 101))
	deadline = time.Now().Add(time.Second)
	for networkStack.Snapshot().DHCPACKs == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if stats := networkStack.Snapshot(); stats.FramesReceived == 0 || stats.FramesSent == 0 || stats.DHCPACKs == 0 {
		t.Fatalf("missing network traffic: %+v", stats)
	}
}

func adapterDHCPExchange(t *testing.T, a networkAdapter, m *busRAM, mac [6]byte, transaction uint64, dhcp *dhcpv4.DHCPv4, rxID uint16) *dhcpv4.DHCPv4 {
	t.Helper()
	payload := dhcp.ToBytes()
	frame := make([]byte, 14+20+8+len(payload))
	copy(frame[:6], []byte{255, 255, 255, 255, 255, 255})
	copy(frame[6:12], mac[:])
	binary.BigEndian.PutUint16(frame[12:], 0x0800)
	ip := frame[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(len(frame)-14))
	ip[8] = 64
	ip[9] = 17
	copy(ip[16:20], []byte{255, 255, 255, 255})
	binary.BigEndian.PutUint16(ip[10:], ipv4Checksum(ip))
	udp := frame[34:]
	binary.BigEndian.PutUint16(udp, 68)
	binary.BigEndian.PutUint16(udp[2:], 67)
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	copy(udp[8:], payload)
	rndis := msg(1, 44+len(frame))
	le.PutUint32(rndis[8:], 36)
	le.PutUint32(rndis[12:], uint32(len(frame)))
	copy(rndis[44:], frame)
	if err := m.Write(50*4096, rndis); err != nil {
		t.Fatal(err)
	}
	desc := make([]byte, 24)
	le.PutUint32(desc[4:], 1)
	le.PutUint32(desc[8:], uint32(len(rndis)))
	le.PutUint64(desc[16:], 50)
	guestSend(t, m, 9, 1, transaction, desc, reqNVSP(107, 0, ^uint32(0), 0))
	adapterTickNetwork(t, a)
	expectCompletion(t, m, transaction, 108)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		write, _ := m.Load32(6 * 4096)
		read, _ := m.Load32(6*4096 + 4)
		if write != read {
			break
		}
		adapterTickNetwork(t, a)
		time.Sleep(time.Millisecond)
	}
	id, packet := expectIndicationID(t, m, 1, rxID)
	response := packet[44:]
	if len(response) < 42 || binary.BigEndian.Uint16(response[12:]) != 0x0800 || response[23] != 17 {
		t.Fatalf("unexpected DHCP frame: %x", response)
	}
	ihl := int(response[14]&15) * 4
	start := 14 + ihl + 8
	if ihl < 20 || start > len(response) {
		t.Fatalf("invalid DHCP IPv4 frame: %x", response)
	}
	result, err := dhcpv4.FromBytes(response[start:])
	if err != nil {
		t.Fatal(err)
	}
	guestAck(t, m, id)
	adapterTickNetwork(t, a)
	return result
}

func ipv4Checksum(p []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(p); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(p[i:]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func matchesDeviceOffer(p []byte, typ vmbus.GUID) bool {
	return len(p) >= 24 && bytes.Equal(p[8:24], typ[:])
}
