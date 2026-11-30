// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package vfiouser

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"

	"golang.org/x/sys/unix"
)

// ServeInterruptChannel consumes the private, fixed-size Unix packet protocol
// used by the experimental x64 VMBus plugin. Each request holds its route
// until an acknowledgement bearing the same ID is received. Any malformed,
// stale, or undeliverable packet is fatal to this channel: the owner must
// stop the VM. The caller owns d; this function closes conn on return.
func ServeInterruptChannel(ctx context.Context, conn *net.UnixConn, d *InterruptDispatcher) error {
	if ctx == nil || conn == nil || d == nil {
		return unix.EINVAL
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	stopWatcher := make(chan struct{})
	defer close(stopWatcher)
	go func() {
		select {
		case <-d.Done():
			conn.Close()
		case <-stopWatcher:
		}
	}()
	pending := make(map[uint64]InterruptRequest)
	for {
		var packet [16]byte
		n, _, flags, _, err := conn.ReadMsgUnix(packet[:], nil)
		if err != nil {
			if failure := d.Err(); failure != nil {
				return failure
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		if n == 0 {
			return io.EOF
		}
		if n != len(packet) || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || packet[1] > 1 || packet[2] < 16 || packet[3] != 0 || packet[4] != 0 || packet[5] != 0 || packet[6] != 0 || packet[7] != 0 {
			return fmt.Errorf("invalid external MSI packet")
		}
		id := binary.LittleEndian.Uint64(packet[8:])
		switch packet[0] {
		case 1:
			r := InterruptRequest{ID: id, VP: uint32(packet[1]), Vector: packet[2]}
			err = d.Submit(r)
			if err == nil {
				pending[id] = r
			}
		case 2:
			r, ok := pending[id]
			if !ok || r.VP != uint32(packet[1]) || r.Vector != packet[2] {
				return fmt.Errorf("external MSI acknowledgement does not match request")
			}
			err = d.Acknowledge(id)
			if err == nil {
				delete(pending, id)
			}
		default:
			return fmt.Errorf("unknown external MSI packet type %d", packet[0])
		}
		if err != nil {
			return fmt.Errorf("external MSI packet %d: %w", packet[0], err)
		}
	}
}
