// SPDX-License-Identifier: MIT OR Apache-2.0

package overlay

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/ethernet"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"pouf/internal/network"
)

// liveness bounds waits that only guard against hangs.
const liveness = 15 * time.Second

func address(ip string) tcpip.Address { return tcpip.AddrFrom4Slice(net.ParseIP(ip).To4()) }

// guest is a synthetic VM: a gVisor stack whose NIC speaks the length-prefixed
// frame stream over a Unix socket, as QEMU's -netdev stream does.
type guest struct {
	t     *testing.T
	stack *stack.Stack
	conn  net.Conn
	wmu   sync.Mutex
}

func newGuest(t *testing.T, sock, ip, macStr string) *guest {
	t.Helper()
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	mac, _ := net.ParseMAC(macStr)
	link := channel.New(256, network.MTU+header.EthernetMinimumSize, tcpip.LinkAddress(mac))
	g := &guest{t: t, conn: conn}
	g.stack = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
	})
	if err := g.stack.CreateNIC(1, ethernet.New(link)); err != nil {
		t.Fatal(err)
	}
	if err := g.stack.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: address(ip), PrefixLen: 24},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("%s", err)
	}
	g.stack.SetRouteTable([]tcpip.Route{
		{Destination: tcpip.AddressWithPrefix{Address: address("10.0.2.0"), PrefixLen: 24}.Subnet(), NIC: 1},
		{Destination: tcpip.AddressWithPrefix{Address: address("255.255.255.255"), PrefixLen: 32}.Subnet(), NIC: 1},
		{Destination: tcpip.AddressWithPrefix{Address: address("0.0.0.0"), PrefixLen: 0}.Subnet(), Gateway: address(network.GatewayIP), NIC: 1},
	})
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			pkt := link.ReadContext(ctx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			pkt.DecRef()
			err := g.send(view.AsSlice())
			view.Release()
			if err != nil {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for {
			var size [4]byte
			if _, err := io.ReadFull(conn, size[:]); err != nil {
				return
			}
			data := make([]byte, binary.BigEndian.Uint32(size[:]))
			if _, err := io.ReadFull(conn, data); err != nil {
				return
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
			link.InjectInbound(0, pkt)
			pkt.DecRef()
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = conn.Close()
		wg.Wait()
		g.stack.Close()
		link.Close()
		g.stack.Wait()
	})
	return g
}

func (g *guest) send(frame []byte) error {
	g.wmu.Lock()
	defer g.wmu.Unlock()
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(frame)))
	if _, err := g.conn.Write(size[:]); err != nil {
		return err
	}
	_, err := g.conn.Write(frame)
	return err
}

func (g *guest) dialTCP(ctx context.Context, addr string) (net.Conn, error) {
	host, port, _ := net.SplitHostPort(addr)
	var n int
	_, _ = fmt.Sscan(port, &n)
	return gonet.DialContextTCP(ctx, g.stack, tcpip.FullAddress{NIC: 1, Addr: address(host), Port: uint16(n)}, ipv4.ProtocolNumber)
}

func (g *guest) get(url string) (int, string, error) {
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		return g.dialTCP(ctx, addr)
	}}, Timeout: liveness}
	resp, err := client.Get(url)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), nil
}

// listenBanner serves a one-line banner on TCP port 22, like a minimal sshd.
func (g *guest) listenBanner(banner string) {
	ln, err := gonet.ListenTCP(g.stack, tcpip.FullAddress{NIC: 1, Port: 22}, ipv4.ProtocolNumber)
	if err != nil {
		g.t.Fatal(err)
	}
	g.t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, banner+"\n")
			_ = c.Close()
		}
	}()
}

func (g *guest) dhcp(mac string) *dhcpv4.DHCPv4 {
	g.t.Helper()
	var q waiter.Queue
	ep, terr := g.stack.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &q)
	if terr != nil {
		g.t.Fatalf("%s", terr)
	}
	ep.SocketOptions().SetBroadcast(true)
	if err := ep.Bind(tcpip.FullAddress{NIC: 1, Port: 68}); err != nil {
		g.t.Fatalf("%s", err)
	}
	conn := gonet.NewUDPConn(&q, ep)
	defer conn.Close()
	hw, _ := net.ParseMAC(mac)
	discover, _ := dhcpv4.NewDiscovery(hw)
	_ = conn.SetDeadline(time.Now().Add(liveness))
	if _, err := conn.WriteTo(discover.ToBytes(), &net.UDPAddr{IP: net.IPv4bcast, Port: 67}); err != nil {
		g.t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, _, err := conn.ReadFrom(buf)
	if err != nil {
		g.t.Fatal(err)
	}
	offer, err := dhcpv4.FromBytes(buf[:n])
	if err != nil {
		g.t.Fatal(err)
	}
	return offer
}

// echo pings dst, retrying while ARP resolves.
func (g *guest) echo(dst string) error {
	var q waiter.Queue
	ep, terr := g.stack.NewEndpoint(icmp.ProtocolNumber4, ipv4.ProtocolNumber, &q)
	if terr != nil {
		return fmt.Errorf("%s", terr)
	}
	conn := gonet.NewUDPConn(&q, ep)
	defer conn.Close()
	if terr := ep.Connect(tcpip.FullAddress{NIC: 1, Addr: address(dst)}); terr != nil {
		return fmt.Errorf("%s", terr)
	}
	packet := make([]byte, header.ICMPv4MinimumSize+4)
	h := header.ICMPv4(packet)
	h.SetType(header.ICMPv4Echo)
	h.SetSequence(7)
	copy(packet[header.ICMPv4MinimumSize:], "ping")
	buf := make([]byte, 256)
	until := time.Now().Add(liveness)
	for time.Now().Before(until) {
		if _, err := conn.Write(packet); err != nil {
			return err
		}
		_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		size, err := conn.Read(buf)
		if err == nil && header.ICMPv4(buf[:size]).Type() == header.ICMPv4EchoReply {
			return nil
		}
	}
	return fmt.Errorf("no echo reply from %s", dst)
}
