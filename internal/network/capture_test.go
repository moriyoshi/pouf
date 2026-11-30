// SPDX-License-Identifier: MIT OR Apache-2.0

package network

import (
	"bytes"
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
)

// waitCaptureQuiesced waits until every frame counted by the port has also
// been recorded. Capture precedes the counters on both directions, so
// equality means the port has nothing in flight.
func waitCaptureQuiesced(t *testing.T, snap func() Snapshot, wantSent int) Snapshot {
	t.Helper()
	until := time.Now().Add(liveness)
	for {
		s := snap()
		if int(s.FramesSent) == wantSent && s.CaptureFrames == s.FramesReceived+s.FramesSent {
			return s
		}
		if time.Now().After(until) {
			t.Fatalf("capture never matched the port counters: %+v", s)
		}
		time.Sleep(time.Millisecond)
	}
}

func containsRec(recs []pcapRec, frame []byte) int {
	n := 0
	for _, r := range recs {
		if bytes.Equal(r.data, frame) {
			n++
		}
	}
	return n
}

func TestFabricCaptureRecordsBothDirectionsIncludingSpoofed(t *testing.T) {
	var buf bytes.Buffer
	pw := NewPcapWriter(&buf, 0)
	f := newTestFabric(t, FabricConfig{})
	a := attachTestPort(t, f, AttachConfig{Name: "a", Capture: pw}, true)
	other := attachTestPort(t, f, AttachConfig{Name: "other"}, false)

	discover, err := dhcpv4.NewDiscovery(a.mac())
	if err != nil {
		t.Fatal(err)
	}
	if offer := a.dhcp(discover); offer.MessageType() != dhcpv4.MessageTypeOffer {
		t.Fatalf("offer: %s", offer.Summary())
	}
	if err := a.echo(GatewayIP); err != nil {
		t.Fatal(err)
	}
	// Port security drops an ARP request that claims another port's MAC.
	spoof := arpFrame(other.mac(), other.mac(), a.att.IP(), GatewayIP)
	if err := a.send(spoof); err != nil {
		t.Fatal(err)
	}
	// The port reader is sequential: a later round trip proves the spoof was judged.
	if err := a.echo(GatewayIP); err != nil {
		t.Fatal(err)
	}

	a.rmu.Lock()
	received := append([][]byte(nil), a.rx...)
	a.rmu.Unlock()
	snap := waitCaptureQuiesced(t, a.att.Snapshot, len(received))
	if snap.SpoofedFramesDropped != 1 {
		t.Fatalf("spoofed dropped: %d", snap.SpoofedFramesDropped)
	}
	recs := parsePcap(t, buf.Bytes())
	if uint64(len(recs)) != snap.CaptureFrames || snap.CaptureBytes != uint64(buf.Len()) || snap.CaptureDropped != 0 || snap.CaptureError != "" {
		t.Fatalf("records %d, snapshot %+v, file %d bytes", len(recs), snap, buf.Len())
	}
	if containsRec(recs, spoof) != 1 {
		t.Fatal("spoofed frame dropped by port security is missing from the capture")
	}
	// Frames toward the guest: every one the guest read is recorded.
	for i, fr := range received {
		if containsRec(recs, fr) == 0 {
			t.Fatalf("frame %d written to the guest is missing from the capture", i)
		}
	}
	// A DHCP offer (to the guest) and DHCP discover plus ICMP echoes (from it) appear.
	var sawOffer, sawDiscover, echoReq, echoReply bool
	for _, r := range recs {
		if hasDHCPReply(r.data) {
			sawOffer = true
		}
		if ip, ihl, ok := ipv4Datagram(r.data); ok && ip[9] == 1 && len(ip) >= ihl+8 {
			switch ip[ihl] {
			case 8:
				echoReq = true
			case 0:
				echoReply = true
			}
		}
		if bytes.Contains(r.data, discover.ToBytes()) {
			sawDiscover = true
		}
	}
	if !sawOffer || !sawDiscover || !echoReq || !echoReply {
		t.Fatalf("offer %v discover %v echo request %v reply %v", sawOffer, sawDiscover, echoReq, echoReply)
	}
	for _, r := range recs {
		if r.incl != r.orig || r.sec == 0 {
			t.Fatalf("record header: %+v", r)
		}
	}
	// A port without Capture reports no capture fields.
	if s := other.att.Snapshot(); s.CaptureFrames != 0 || s.CaptureBytes != 0 {
		t.Fatalf("uncaptured port: %+v", s)
	}
}

func TestFabricCaptureCapReportedInSnapshot(t *testing.T) {
	var buf bytes.Buffer
	pw := NewPcapWriter(&buf, 24+2*(16+60))
	f := newTestFabric(t, FabricConfig{})
	a := attachTestPort(t, f, AttachConfig{Name: "a", Capture: pw}, false)
	for i := 0; i < 4; i++ {
		if err := a.send(udpFrame(a.mac(), net.HardwareAddr{255, 255, 255, 255, 255, 255}, a.att.IP(), "10.0.2.255", 1000, 2000, []byte{byte(i)})); err != nil {
			t.Fatal(err)
		}
	}
	until := time.Now().Add(liveness)
	for a.att.Snapshot().FramesReceived < 4 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	s := a.att.Snapshot()
	if s.FramesReceived != 4 || s.CaptureFrames+s.CaptureDropped != 4 || s.CaptureDropped == 0 || s.CaptureBytes > uint64(24+2*(16+60)) {
		t.Fatalf("snapshot: %+v", s)
	}
}

func TestLegacyNetworkCaptureRecordsFrames(t *testing.T) {
	var buf bytes.Buffer
	pw := NewPcapWriter(&buf, 0)
	n, err := New(t.Context(), Config{Capture: pw})
	if err != nil {
		t.Fatal(err)
	}
	guest := testGuest(t, n)
	conn, err := listenUDP(guest, "", 68, true)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(liveness))
	mac, _ := net.ParseMAC(GuestMAC)
	discover, _ := dhcpv4.NewDiscovery(mac)
	if offer := exchangeDHCP(t, conn, discover); offer.MessageType() != dhcpv4.MessageTypeOffer {
		t.Fatalf("offer: %s", offer.Summary())
	}
	s := n.Snapshot()
	until := time.Now().Add(liveness)
	for (s.CaptureFrames < 2 || s.CaptureFrames != s.FramesReceived+s.FramesSent) && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
		s = n.Snapshot()
	}
	recs := parsePcap(t, buf.Bytes())
	if uint64(len(recs)) != s.CaptureFrames || s.CaptureFrames < 2 || s.CaptureBytes != uint64(buf.Len()) {
		t.Fatalf("records %d, snapshot %+v", len(recs), s)
	}
	var offers int
	for _, r := range recs {
		if hasDHCPReply(r.data) {
			offers++
		}
	}
	if offers == 0 {
		t.Fatal("DHCP offer not captured")
	}
}

func TestLegacyNetworkWithoutCaptureHasNoCaptureFields(t *testing.T) {
	n, guest := newFixture(t, false)
	conn, err := listenUDP(guest, "", 68, true)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(liveness))
	mac, _ := net.ParseMAC(GuestMAC)
	discover, _ := dhcpv4.NewDiscovery(mac)
	exchangeDHCP(t, conn, discover)
	s := n.Snapshot()
	if s.CaptureFrames != 0 || s.CaptureBytes != 0 || s.CaptureDropped != 0 || s.CaptureError != "" {
		t.Fatalf("capture fields: %+v", s)
	}
	if data, err := json.Marshal(s); err != nil || bytes.Contains(data, []byte("capture_")) {
		t.Fatalf("snapshot JSON mentions capture: %s %v", data, err)
	}
}
