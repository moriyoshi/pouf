// SPDX-License-Identifier: MIT OR Apache-2.0

package vmbus

import (
	"encoding/binary"
	"testing"
	"time"
)

// NetBSD's BSD-licensed integration service selects version 3.0, changes
// the response flags, and increments the heartbeat sequence. This fixture
// exercises that wire behavior through the emulated VMBus rings; it does not
// execute a NetBSD driver or prove guest boot.
// https://github.com/NetBSD/src/blob/netbsd-10/sys/dev/hyperv/hvheartbeat.c
// https://github.com/NetBSD/src/blob/netbsd-10/sys/dev/hyperv/vmbusic.c
func TestNetBSDHeartbeatWire(t *testing.T) {
	a, m, _ := adapterFixture(t, 128)
	adapterOpen(t, a)
	now := time.Unix(1700000000, 0)
	tick(t, a, now)
	reply := func(p Packet, heartbeat bool) Packet {
		t.Helper()
		if len(p.Data) < 44 {
			t.Fatalf("short integration message: %d", len(p.Data))
		}
		p.Flags = 0
		p.Data = append([]byte(nil), p.Data...)
		p.Data[25] = 5
		if heartbeat {
			binary.LittleEndian.PutUint64(p.Data[28:], binary.LittleEndian.Uint64(p.Data[28:])+1)
		} else {
			binary.LittleEndian.PutUint16(p.Data[18:], 16)
			binary.LittleEndian.PutUint16(p.Data[28:], 1)
			binary.LittleEndian.PutUint16(p.Data[30:], 1)
			binary.LittleEndian.PutUint32(p.Data[36:], 3)
			binary.LittleEndian.PutUint32(p.Data[40:], 3)
		}
		return p
	}
	guestWrite(t, m, reply(guestRead(t, m), false))
	tick(t, a, now.Add(time.Millisecond))
	if s := a.Snapshot().Heartbeat; !s.Negotiated || s.Alive {
		t.Fatalf("negotiation state: %+v", s)
	}
	guestWrite(t, m, reply(guestRead(t, m), true))
	tick(t, a, now.Add(2*time.Millisecond))
	if s := a.Snapshot().Heartbeat; !s.Alive || s.Replies != 1 || s.LastSequence != 1 {
		t.Fatalf("heartbeat state: %+v", s)
	}
}
