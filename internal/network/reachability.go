// SPDX-License-Identifier: MIT OR Apache-2.0

package network

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// ProbeGuest sends a single ICMP echo request from the isolated gateway and
// requires a reply containing a fresh random token. It checks reachability of
// the configured guest address; guest firewalls may block echo requests.
func (a *Attachment) ProbeGuest(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("guest probe needs a context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var queue waiter.Queue
	ep, tcpErr := a.f.stack.NewEndpoint(icmp.ProtocolNumber4, ipv4.ProtocolNumber, &queue)
	if tcpErr != nil {
		return fmt.Errorf("create ICMP endpoint: %s", tcpErr)
	}
	conn := gonet.NewUDPConn(&queue, ep)
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if tcpErr := ep.Connect(tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4Slice(a.ip)}); tcpErr != nil {
		return fmt.Errorf("connect ICMP endpoint: %s", tcpErr)
	}
	deadline := time.Now().Add(time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return err
	}
	packet := make([]byte, header.ICMPv4MinimumSize+len(token))
	h := header.ICMPv4(packet)
	h.SetType(header.ICMPv4Echo)
	h.SetSequence(1)
	copy(packet[header.ICMPv4MinimumSize:], token[:])
	if _, err := conn.Write(packet); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("send ICMP echo: %w", err)
	}
	buf := make([]byte, 256)
	for {
		count, err := conn.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("receive ICMP echo: %w", err)
		}
		if count == len(packet) && header.ICMPv4(buf[:count]).Type() == header.ICMPv4EchoReply && bytes.Equal(buf[header.ICMPv4MinimumSize:count], token[:]) {
			return nil
		}
	}
}

// WaitGuest retries the probe until it succeeds or ctx is canceled. A timeout
// does not distinguish a blocked ICMP echo from an unreachable guest.
func (a *Attachment) WaitGuest(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("guest probe needs a context")
	}
	return waitGuest(ctx, a.ProbeGuest)
}

// ProbeGuest probes the network's only guest; see Attachment.ProbeGuest.
func (n *Network) ProbeGuest(ctx context.Context) error { return n.att.ProbeGuest(ctx) }

// WaitGuest retries ProbeGuest until it succeeds or ctx is canceled.
func (n *Network) WaitGuest(ctx context.Context) error { return n.att.WaitGuest(ctx) }

func waitGuest(ctx context.Context, probe func(context.Context) error) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := probe(ctx); err == nil {
			return nil
		}
		timer := time.NewTimer(time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
