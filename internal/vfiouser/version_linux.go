// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package vfiouser

// Version and capability negotiation follows the public protocol specification:
// https://www.qemu.org/docs/master/interop/vfio-user.html#vfio-user-version
import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// VersionLimits are the limits applying to this connection. MaxDataTransfer
// is the smaller of the client's advertised receive limit and our own limit.
// MaxMessageFDs is the client's receive limit, capped by this transport.
// MaxDMAMaps is the number of mappings the server can accept.
type VersionLimits struct {
	MaxDataTransfer uint64
	MaxMessageFDs   uint64
	MaxDMAMaps      uint64
}

// NegotiateServer receives and replies to the mandatory initial VERSION
// request. It owns the handshake and must be called before any other receiver
// or device operation is started. Any failure closes the connection. Only
// protocol version 0.0 and message-based DMA are currently supported.
func NegotiateServer(ctx context.Context, peer *Peer) (VersionLimits, error) {
	limits, _, err := negotiateServer(ctx, peer, false)
	return limits, err
}

// NegotiateServerWithDMA enables the optional twin socket when the client
// offers it. The returned DMA peer is either the original peer or a separate
// server-to-client channel owned by the caller. The owner must close both
// channels on shutdown or if either channel fails.
func NegotiateServerWithDMA(ctx context.Context, peer *Peer) (VersionLimits, *Peer, error) {
	return negotiateServer(ctx, peer, true)
}

func negotiateServer(ctx context.Context, peer *Peer, enableTwin bool) (limits VersionLimits, dmaPeer *Peer, err error) {
	if peer == nil || ctx == nil {
		return limits, nil, errors.New("vfio-user: nil peer or context")
	}
	dmaPeer = peer
	defer func() {
		if err != nil {
			_ = peer.Close()
			if dmaPeer != nil && dmaPeer != peer {
				_ = dmaPeer.Close()
			}
		}
	}()
	request, err := peer.Receive(ctx)
	if err != nil {
		return limits, dmaPeer, err
	}
	defer request.CloseFDs()
	if request.Command != 1 || request.Flags != 0 || len(request.FDs) != 0 || len(request.Data) < 4 {
		return limits, dmaPeer, errors.New("vfio-user: invalid initial VERSION request")
	}
	if binary.LittleEndian.Uint16(request.Data) != 0 {
		return limits, dmaPeer, errors.New("vfio-user: unsupported protocol major version")
	}
	// The protocol specifies defaults when capabilities are not advertised.
	limits = VersionLimits{MaxDataTransfer: MaxDMATransfer, MaxMessageFDs: 1, MaxDMAMaps: MaxDMAMaps}
	var capabilities map[string]json.RawMessage
	if len(request.Data) > 4 {
		data := request.Data[4:]
		if data[len(data)-1] != 0 || bytes.IndexByte(data[:len(data)-1], 0) >= 0 || !utf8.Valid(data[:len(data)-1]) {
			return limits, dmaPeer, errors.New("vfio-user: malformed version data")
		}
		var version struct {
			Capabilities map[string]json.RawMessage `json:"capabilities"`
		}
		if err := json.Unmarshal(data[:len(data)-1], &version); err != nil {
			return limits, dmaPeer, fmt.Errorf("vfio-user: invalid version JSON: %w", err)
		}
		capabilities = version.Capabilities
	}
	responseCaps := make(map[string]any)
	for _, c := range []struct {
		name   string
		local  uint64
		target *uint64
	}{
		{"max_msg_fds", MaxMessageFDs, &limits.MaxMessageFDs},
		{"max_data_xfer_size", MaxDMATransfer, &limits.MaxDataTransfer},
		{"max_dma_maps", MaxDMAMaps, nil},
	} {
		value, offered := capabilities[c.name]
		if !offered {
			continue
		}
		var n uint64
		if err := json.Unmarshal(value, &n); err != nil || n == 0 || bytes.Equal(value, []byte("null")) {
			return limits, dmaPeer, fmt.Errorf("vfio-user: invalid %s capability", c.name)
		}
		if c.target != nil {
			*c.target = min(n, c.local)
		}
		responseCaps[c.name] = c.local
	}
	// Omitting max_dma_maps implies support for 65535 mappings. The current
	// bounded mapping table cannot promise that default.
	if _, offered := capabilities["max_dma_maps"]; !offered {
		return limits, dmaPeer, errors.New("vfio-user: client must negotiate max_dma_maps")
	}
	var clientFD = -1
	defer func() {
		if clientFD >= 0 {
			_ = unix.Close(clientFD)
		}
	}()
	if raw, offered := capabilities["twin_socket"]; enableTwin && offered {
		var twin struct {
			Supported bool `json:"supported"`
		}
		if err := json.Unmarshal(raw, &twin); err != nil || bytes.Equal(raw, []byte("null")) {
			return limits, dmaPeer, errors.New("vfio-user: invalid twin_socket capability")
		}
		if twin.Supported {
			fds, socketErr := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
			if socketErr != nil {
				return limits, dmaPeer, socketErr
			}
			clientFD = fds[1]
			file := os.NewFile(uintptr(fds[0]), "vfio-user-dma")
			conn, connErr := net.FileConn(file)
			_ = file.Close()
			if connErr != nil {
				return limits, dmaPeer, connErr
			}
			dmaPeer, connErr = NewPeer(conn.(*net.UnixConn))
			if connErr != nil {
				_ = conn.Close()
				return limits, nil, connErr
			}
			responseCaps["twin_socket"] = struct {
				Supported bool `json:"supported"`
				FDIndex   int  `json:"fd_index"`
			}{true, 0}
		}
	}
	response := make([]byte, 4) // major 0, minor 0
	if len(responseCaps) != 0 {
		data, marshalErr := json.Marshal(struct {
			Capabilities map[string]any `json:"capabilities"`
		}{responseCaps})
		if marshalErr != nil {
			return limits, dmaPeer, marshalErr
		}
		response = append(response, data...)
		response = append(response, 0)
	}
	var fds []int
	if clientFD >= 0 {
		fds = []int{clientFD}
	}
	if err := peer.Reply(request, response, fds, 0); err != nil {
		return limits, dmaPeer, err
	}
	return limits, dmaPeer, nil
}
