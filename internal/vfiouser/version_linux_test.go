// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package vfiouser

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func versionBody(major, minor uint16, caps string) []byte {
	body := make([]byte, 4)
	binary.LittleEndian.PutUint16(body, major)
	binary.LittleEndian.PutUint16(body[2:], minor)
	if caps != "" {
		body = append(body, []byte(caps)...)
		body = append(body, 0)
	}
	return body
}

func TestNegotiateTwinSocketCarriesIndependentDMA(t *testing.T) {
	server, client := peerPair(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	type result struct {
		dma *Peer
		err error
	}
	negotiated := make(chan result, 1)
	go func() {
		_, dma, err := NegotiateServerWithDMA(ctx, server)
		negotiated <- result{dma, err}
	}()
	body := versionBody(0, 0, `{"capabilities":{"max_dma_maps":4096,"twin_socket":{"supported":true}}}`)
	reply, err := client.Call(ctx, 1, body)
	if err != nil {
		t.Fatal(err)
	}
	defer reply.CloseFDs()
	got := <-negotiated
	if got.err != nil || got.dma == nil || got.dma == server || len(reply.FDs) != 1 {
		t.Fatalf("negotiation: dma=%p error=%v fds=%d", got.dma, got.err, len(reply.FDs))
	}
	defer got.dma.Close()
	var version struct {
		Capabilities struct {
			Twin struct {
				Supported bool `json:"supported"`
				FDIndex   int  `json:"fd_index"`
			} `json:"twin_socket"`
		} `json:"capabilities"`
	}
	if err := json.Unmarshal(reply.Data[4:len(reply.Data)-1], &version); err != nil || !version.Capabilities.Twin.Supported || version.Capabilities.Twin.FDIndex != 0 {
		t.Fatalf("invalid reply: %s %v", reply.Data[4:], err)
	}
	file := os.NewFile(uintptr(reply.FDs[0]), "client-dma")
	reply.FDs = nil
	conn, err := net.FileConn(file)
	_ = file.Close()
	if err != nil {
		t.Fatal(err)
	}
	twinClient, err := NewPeer(conn.(*net.UnixConn))
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	defer twinClient.Close()
	dmaDone := make(chan error, 1)
	go func() { _, err := got.dma.Call(ctx, 11, []byte("dma")); dmaDone <- err }()
	dmaRequest, err := twinClient.Receive(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer dmaRequest.CloseFDs()
	// A main-channel command completes while the DMA reply remains pending.
	mainDone := make(chan error, 1)
	go func() { _, err := client.Call(ctx, 7, nil); mainDone <- err }()
	mainRequest, err := server.Receive(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer mainRequest.CloseFDs()
	if err := server.Reply(mainRequest, nil, nil, 0); err != nil {
		t.Fatal(err)
	}
	if err := <-mainDone; err != nil {
		t.Fatal(err)
	}
	if err := twinClient.Reply(dmaRequest, nil, nil, 0); err != nil {
		t.Fatal(err)
	}
	if err := <-dmaDone; err != nil {
		t.Fatal(err)
	}
}

func TestNegotiateTwinFallback(t *testing.T) {
	server, client := peerPair(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan *Peer, 1)
	go func() {
		_, dma, err := NegotiateServerWithDMA(ctx, server)
		if err != nil {
			t.Error(err)
		}
		done <- dma
	}()
	reply, err := client.Call(ctx, 1, versionBody(0, 0, `{"capabilities":{"max_dma_maps":4096}}`))
	if err != nil {
		t.Fatal(err)
	}
	defer reply.CloseFDs()
	if dma := <-done; dma != server || len(reply.FDs) != 0 {
		t.Fatalf("expected single-socket fallback")
	}
}

func TestNegotiateServer(t *testing.T) {
	server, client := peerPair(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	type result struct {
		limits VersionLimits
		err    error
	}
	done := make(chan result, 1)
	go func() { limits, err := NegotiateServer(ctx, server); done <- result{limits, err} }()
	body := versionBody(0, 3, `{"capabilities":{"max_msg_fds":3,"max_data_xfer_size":2048,"max_dma_maps":65535,"twin_socket":{"supported":true}}}`)
	reply, err := client.Call(ctx, 1, body)
	if err != nil {
		t.Fatal(err)
	}
	defer reply.CloseFDs()
	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	if r.limits != (VersionLimits{MaxDataTransfer: 2048, MaxMessageFDs: 3, MaxDMAMaps: MaxDMAMaps}) {
		t.Fatalf("limits: %+v", r.limits)
	}
	if len(reply.Data) < 6 || binary.LittleEndian.Uint32(reply.Data) != 0 || reply.Data[len(reply.Data)-1] != 0 {
		t.Fatalf("invalid response %x", reply.Data)
	}
	var data struct {
		Capabilities map[string]json.RawMessage `json:"capabilities"`
	}
	if err := json.Unmarshal(reply.Data[4:len(reply.Data)-1], &data); err != nil {
		t.Fatal(err)
	}
	if len(data.Capabilities) != 3 || string(data.Capabilities["max_dma_maps"]) != "4096" || data.Capabilities["twin_socket"] != nil {
		t.Fatalf("capabilities: %s", reply.Data[4:])
	}
}

func TestNegotiateServerRejectsInvalidHandshake(t *testing.T) {
	cases := []struct {
		name    string
		command uint16
		body    []byte
		want    string
	}{
		{"wrong command", 2, nil, "initial VERSION"},
		{"short", 1, []byte{0}, "initial VERSION"},
		{"major", 1, versionBody(1, 0, ""), "major"},
		{"missing map limit", 1, versionBody(0, 0, `{"capabilities":{}}`), "max_dma_maps"},
		{"zero transfer", 1, versionBody(0, 0, `{"capabilities":{"max_dma_maps":10,"max_data_xfer_size":0}}`), "max_data_xfer_size"},
		{"bad type", 1, versionBody(0, 0, `{"capabilities":{"max_dma_maps":"10"}}`), "max_dma_maps"},
		{"null", 1, versionBody(0, 0, `{"capabilities":{"max_dma_maps":null}}`), "max_dma_maps"},
		{"bad json", 1, versionBody(0, 0, "{"), "JSON"},
		{"missing nul", 1, append(versionBody(0, 0, ""), '{'), "malformed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server, client := peerPair(t)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { _, err := NegotiateServer(ctx, server); done <- err }()
			_, err := client.Call(ctx, tc.command, tc.body)
			if err == nil {
				t.Fatal("invalid handshake accepted")
			}
			if err := <-done; err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("server error %v; want %s", err, tc.want)
			}
		})
	}
}
