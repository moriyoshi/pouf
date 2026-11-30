// SPDX-License-Identifier: MIT OR Apache-2.0

package network

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// legacyGolden are SHA-256 digests of the raw BOOTP payloads (OFFER then ACK)
// and proxy ARP replies that the default addressing produced before custom
// subnets existed. They pin the one-guest network and zero-Subnet overlays to
// those bytes.
var legacyGolden = map[string]string{
	"one-guest/ec2/offer":    "e4988ec8d83a05add0b5a548f12904a2de577c77a66d6cb47f68f44ee5dea40c",
	"one-guest/ec2/ack":      "08f3f9967678f1b2a3349df0e1185dd66af2dc333da0348b486ce7f286f7741f",
	"one-guest/gce/offer":    "e1dc047a476c89388508b18d84a91b50675d3128b986ea73e645e549db323415",
	"one-guest/gce/ack":      "59d952a67a71d311cd197d37b5fcdc5289ddbe3af492374d0e9181188e73ec1e",
	"one-guest/azure/offer":  "637afe436be18c327a56b93c25d29756fb717adb595c142ffa58ecfb32475bfa",
	"one-guest/azure/ack":    "5123ed2dc803201077f7718eb07ca7b204153a4f81dde081e9a99abb677722b3",
	"one-guest/none/offer":   "4c9a857bfa7e0a882abb37c3ee0a2176bc5b414294f36749497075e9e04e8183",
	"one-guest/none/ack":     "fcd94a68623dd2c24c4e8be5571642510fd3c50e5f35984e2e84169923b4e57d",
	"overlay/ec2/offer":      "e4988ec8d83a05add0b5a548f12904a2de577c77a66d6cb47f68f44ee5dea40c",
	"overlay/ec2/ack":        "08f3f9967678f1b2a3349df0e1185dd66af2dc333da0348b486ce7f286f7741f",
	"overlay/gce/offer":      "a81c8f9f78dbef1010e99f9c29e21ff377a40298fc5f48571e34b7d948740801",
	"overlay/gce/ack":        "feef79e46d3ae4916c8f8343cb5f4261195bf7366925e17a11395d3becb61357",
	"overlay/azure/offer":    "637afe436be18c327a56b93c25d29756fb717adb595c142ffa58ecfb32475bfa",
	"overlay/azure/ack":      "5123ed2dc803201077f7718eb07ca7b204153a4f81dde081e9a99abb677722b3",
	"overlay/none/offer":     "4c9a857bfa7e0a882abb37c3ee0a2176bc5b414294f36749497075e9e04e8183",
	"overlay/none/ack":       "fcd94a68623dd2c24c4e8be5571642510fd3c50e5f35984e2e84169923b4e57d",
	"overlay/ec2/arp-peer":   "f7452522840e47e93e37716506ccce3e231bfe5cd3dcdcd45227a3fdd6b2ff01",
	"overlay/gce/arp-peer":   "bc35373c45e4cb284520c3808e0cee74046328ce780c0d48aa05454ecfbb4ab5",
	"overlay/azure/arp-peer": "5b71bf26eff4ced0f0c80d27cf99e568a71e944ebbd2c8dcc3fdb0831869c5b9",
	"overlay/ec2/arp-gw":     "abfd72e1f431501fd902935df991c018ecfe630000d800593b645cf48ad03c8c",
}

func digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// rawDHCP runs DISCOVER and REQUEST with a fixed transaction ID and returns
// the raw OFFER and ACK payloads.
func rawDHCP(t *testing.T, s *stack.Stack, mac net.HardwareAddr) (offer, ack []byte) {
	t.Helper()
	conn, err := listenUDP(s, "", 68, true)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(liveness))
	exchange := func(req *dhcpv4.DHCPv4) []byte {
		if _, err := conn.WriteTo(req.ToBytes(), &net.UDPAddr{IP: net.IPv4bcast, Port: 67}); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4096)
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		return buf[:n]
	}
	discover, err := dhcpv4.NewDiscovery(mac)
	if err != nil {
		t.Fatal(err)
	}
	discover.TransactionID = dhcpv4.TransactionID{0x50, 0x6f, 0x75, 0x66}
	offer = exchange(discover)
	parsed, err := dhcpv4.FromBytes(offer)
	if err != nil {
		t.Fatal(err)
	}
	request, err := dhcpv4.NewRequestFromOffer(parsed)
	if err != nil {
		t.Fatal(err)
	}
	return offer, exchange(request)
}

func TestLegacyAddressingBytesUnchanged(t *testing.T) {
	got := map[string]string{}
	handler := http.NotFoundHandler()
	for _, provider := range []string{"ec2", "gce", "azure", "none"} {
		cfg := Config{MetadataProvider: provider, Metadata: handler}
		fcfg := FabricConfig{Name: "lab", Provider: provider, Metadata: true}
		acfg := AttachConfig{Name: "a", Metadata: handler}
		switch provider {
		case "azure":
			cfg.WireServer, fcfg.WireServer, acfg.WireServer = handler, true, handler
		case "none":
			cfg = Config{}
			fcfg = FabricConfig{Name: "lab"}
			acfg = AttachConfig{Name: "a"}
		}
		n, err := New(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		mac, _ := net.ParseMAC(GuestMAC)
		offer, ack := rawDHCP(t, testGuest(t, n), mac)
		got["one-guest/"+provider+"/offer"], got["one-guest/"+provider+"/ack"] = digest(offer), digest(ack)

		f := newTestFabric(t, fcfg)
		p := attachTestPort(t, f, acfg, true)
		offer, ack = rawDHCP(t, p.stack, p.mac())
		got["overlay/"+provider+"/offer"], got["overlay/"+provider+"/ack"] = digest(offer), digest(ack)

		if provider == "none" {
			continue
		}
		// Proxy ARP for a peer's lease, answered by the fabric itself.
		raw := attachTestPort(t, f, AttachConfig{Name: "raw"}, false)
		if err := raw.send(arpFrame(raw.mac(), raw.mac(), raw.att.IP(), p.att.IP())); err != nil {
			t.Fatal(err)
		}
		isReply := func(target string) func([]byte) bool {
			return func(fr []byte) bool {
				op, _, spa, ok := frameARP(fr)
				return ok && op == 2 && net.IP(spa).String() == target
			}
		}
		if !raw.waitFrame(isReply(p.att.IP())) {
			t.Fatalf("%s: no proxy ARP reply", provider)
		}
		got["overlay/"+provider+"/arp-peer"] = digest(firstFrame(raw, isReply(p.att.IP())))
		if provider == "ec2" {
			// The services stack's reply for the gateway.
			if err := raw.send(arpFrame(raw.mac(), raw.mac(), raw.att.IP(), GatewayIP)); err != nil {
				t.Fatal(err)
			}
			if !raw.waitFrame(isReply(GatewayIP)) {
				t.Fatal("no gateway ARP reply")
			}
			got["overlay/ec2/arp-gw"] = digest(firstFrame(raw, isReply(GatewayIP)))
		}
	}
	for key, want := range legacyGolden {
		if got[key] != want {
			t.Errorf("%s: digest %s, want %s", key, got[key], want)
		}
	}
	if len(got) != len(legacyGolden) {
		t.Errorf("computed %d digests, golden has %d", len(got), len(legacyGolden))
	}
}

func firstFrame(p *testPort, pred func([]byte) bool) []byte {
	p.rmu.Lock()
	defer p.rmu.Unlock()
	for _, fr := range p.rx {
		if pred(fr) {
			return fr
		}
	}
	return nil
}
