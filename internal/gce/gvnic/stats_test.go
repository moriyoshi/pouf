// SPDX-License-Identifier: MIT OR Apache-2.0

package gvnic

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestOversizeDropWithoutFrameUsesLiveQueue(t *testing.T) {
	mgr := &GQIManager{}
	if mgr.DropOversize() || mgr.rx[0].oversizeDrops != 0 {
		t.Fatal("drop accepted without an RX queue")
	}
	mgr.rx[2].queue = &GQIRxQueue{}
	if !mgr.DropOversize() || mgr.rx[2].oversizeDrops != 1 || mgr.rx[0].oversizeDrops != 0 {
		t.Fatal("drop not attributed to the first live RX queue")
	}
}

func TestGQIStatsLifecycleAndDMA(t *testing.T) {
	m := &adminMemory{memory: memory{bytes: make([]byte, 0x10000)}}
	a, _ := NewAdminQueue(m, 3, 0x1000)
	mgr, _ := a.EnableGQI(3)
	binary.BigEndian.PutUint64(m.bytes[0x5000:], 0x7000)
	if err := a.pages.Register(m, 1, 1, 0x5000); err != nil {
		t.Fatal(err)
	}
	q, err := NewGQIRxQueue(m, a.pages, 1, 0x3000, 0x4000, 4, 2048)
	if err != nil {
		t.Fatal(err)
	}
	mgr.rx[0].queue = q
	mgr.rx[0].regions = []guestRange{{0x3000, 256}, {0x4000, 32}, {0x7000, PageSize}}
	for i := 0; i < 136; i++ {
		m.bytes[0x8000+i] = 0xa5
	}
	cmd := m.bytes[0x1000:0x1040]
	binary.BigEndian.PutUint32(cmd, 12)
	binary.BigEndian.PutUint64(cmd[8:], 200)
	binary.BigEndian.PutUint64(cmd[16:], 0x8000)
	binary.BigEndian.PutUint64(cmd[24:], 20)
	if err := a.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	m.failAddr = 0x1004
	if n, err := a.Process(1); n != 0 || !errors.Is(err, fault) || mgr.stats != nil {
		t.Fatal("failed registration committed")
	}
	m.failAddr = 0
	if n, err := a.Process(1); n != 1 || err != nil || mgr.StatsInterval() != 20 {
		t.Fatalf("register: %d %v", n, err)
	}
	if mgr.freeRanges([]guestRange{{0x8000, 8}}) {
		t.Fatal("report may alias queue resources")
	}
	mgr.DropOversize()
	mgr.DropOversize()
	frame := make([]byte, 60)
	if accepted, err := mgr.Receive(frame); accepted || !errors.Is(err, ErrNoReceiveBuffer) {
		t.Fatalf("retryable receive: %v %v", accepted, err)
	}
	for i := 0; i < 2; i++ {
		if accepted, err := mgr.ReceiveDroppingOnNoBuffer(frame); accepted || !errors.Is(err, ErrNoReceiveBuffer) {
			t.Fatalf("dropped receive: %v %v", accepted, err)
		}
	}
	m.failAddr = 0x8088
	if err := mgr.RefreshStats(); !errors.Is(err, fault) {
		t.Fatal("missing statistics DMA error")
	}
	m.failAddr = 0
	if err := mgr.RefreshStats(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 136; i++ {
		if m.bytes[0x8000+i] != 0xa5 {
			t.Fatal("driver-owned stats changed")
		}
	}
	for i, name := range []uint32{65, 66, 67, 68} {
		base := 0x8088 + 16*i
		if binary.BigEndian.Uint32(m.bytes[base:]) != name || binary.BigEndian.Uint32(m.bytes[base+4:]) != 0 {
			t.Fatal("bad device stats entry")
		}
		want := uint64(0)
		if name == 66 || name == 67 {
			want = 2
		}
		if binary.BigEndian.Uint64(m.bytes[base+8:]) != want {
			t.Fatal("bad statistics value")
		}
	}
	// Re-register the same period into a different buffer. A delayed timer
	// from the previous report must not publish to the new one.
	_, oldToken := mgr.StatsSchedule()
	var replacement [64]byte
	binary.BigEndian.PutUint64(replacement[8:], 200)
	binary.BigEndian.PutUint64(replacement[16:], 0x9000)
	binary.BigEndian.PutUint64(replacement[24:], 20)
	for i := 0; i < 200; i++ {
		m.bytes[0x9000+i] = 0xa5
	}
	if status, _, _, err := mgr.prepareStats(replacement[:]); status != StatusPassed || err != nil {
		t.Fatalf("replace stats: status=%x err=%v", status, err)
	}
	period, newToken := mgr.StatsSchedule()
	if period != 20 || oldToken == newToken {
		t.Fatal("replacement did not acquire a new timer identity")
	}
	if err := mgr.RefreshStatsIfCurrent(oldToken); err != nil {
		t.Fatal(err)
	}
	for _, value := range m.bytes[0x9000 : 0x9000+200] {
		if value != 0xa5 {
			t.Fatal("stale timer wrote replacement report")
		}
	}
	if err := mgr.RefreshStatsIfCurrent(newToken); err != nil || binary.BigEndian.Uint32(m.bytes[0x9088:]) != 65 {
		t.Fatalf("new report was not published: %v", err)
	}
	// The last queue teardown stops reporting only after status publication.
	destroy := m.bytes[0x1040:0x1080]
	binary.BigEndian.PutUint32(destroy, 8)
	if err := a.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	m.failAddr = 0x1044
	if _, err := a.Process(1); !errors.Is(err, fault) || mgr.stats == nil || mgr.rx[0].queue == nil {
		t.Fatal("failed destroy revoked report")
	}
	m.failAddr = 0
	if n, err := a.Process(1); n != 1 || err != nil || mgr.stats != nil || mgr.StatsInterval() != 0 {
		t.Fatal("destroy retained report")
	}
}

func TestGQIStatsRejectsInvalidAndOverlappingReports(t *testing.T) {
	m := &adminMemory{memory: memory{bytes: make([]byte, 0x10000)}}
	a, _ := NewAdminQueue(m, 3, 0x1000)
	mgr, _ := a.EnableGQI(3)
	var cmd [64]byte
	binary.BigEndian.PutUint32(cmd[:], 12)
	binary.BigEndian.PutUint64(cmd[8:], 200)
	binary.BigEndian.PutUint64(cmd[16:], 0x1000)
	binary.BigEndian.PutUint64(cmd[24:], 20)
	if status, _, _, _ := mgr.prepareStats(cmd[:]); status != StatusInvalid {
		t.Fatal("admin ring overlap accepted")
	}
	binary.BigEndian.PutUint64(cmd[16:], 0x8000)
	binary.BigEndian.PutUint64(cmd[8:], 199)
	if status, _, _, _ := mgr.prepareStats(cmd[:]); status != StatusInvalid {
		t.Fatal("bad length accepted")
	}
	binary.BigEndian.PutUint64(cmd[8:], 200)
	binary.BigEndian.PutUint64(cmd[24:], 0)
	if status, _, _, _ := mgr.prepareStats(cmd[:]); status != StatusInvalid {
		t.Fatal("zero interval accepted")
	}
	binary.BigEndian.PutUint64(cmd[24:], 20)
	if status, rollback, _, _ := mgr.prepareStats(cmd[:]); status != StatusPassed {
		t.Fatal("valid report rejected")
	} else {
		rollback()
	}
	if mgr.stats != nil {
		t.Fatal("rollback retained report")
	}
}

func TestGQIStatsDeconfigureRevokesAfterCompletion(t *testing.T) {
	m := &adminMemory{memory: memory{bytes: make([]byte, 0x10000)}}
	a, _ := NewAdminQueue(m, 3, 0x1000)
	mgr, _ := a.EnableGQI(3)
	mgr.resources = &gqiResources{}
	mgr.stats = &gqiStats{region: guestRange{0x8000, 200}, interval: 20}
	binary.BigEndian.PutUint32(m.bytes[0x1000:], 9)
	if err := a.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	m.failAddr = 0x1004
	if _, err := a.Process(1); !errors.Is(err, fault) || mgr.stats == nil || mgr.resources == nil {
		t.Fatal("failed deconfigure revoked resources")
	}
	m.failAddr = 0
	if n, err := a.Process(1); n != 1 || err != nil || mgr.stats != nil || mgr.resources != nil {
		t.Fatal("deconfigure retained stats")
	}
}

// A report that passes registration but is too small for the queues created
// before it must not fail the endpoint on the first timer refresh; it is
// withheld exactly like a report whose fixed layout no longer matches.
func TestGQIStatsUndersizedReportIsSkipped(t *testing.T) {
	m := &adminMemory{memory: memory{bytes: make([]byte, 0x200000)}}
	be := binary.BigEndian
	const base = 0x1000
	q, err := NewAdminQueue(m, 4096, base)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.EnableDiscovery([6]byte{2, 0, 0, 0, 0, 1}); err != nil {
		t.Fatal(err)
	}
	g, err := q.EnableGQI(3)
	if err != nil {
		t.Fatal(err)
	}
	be.PutUint64(m.bytes[0x3200:], 0x100000)
	be.PutUint64(m.bytes[0x3208:], 0x101000)
	var cmds [][]byte
	next := func() []byte { b := make([]byte, 64); cmds = append(cmds, b); return b }
	b := next() // register QPL 1
	be.PutUint32(b, 3)
	be.PutUint32(b[8:], 1)
	be.PutUint32(b[12:], 1)
	be.PutUint64(b[16:], 0x3200)
	b = next() // register QPL 2
	be.PutUint32(b, 3)
	be.PutUint32(b[8:], 2)
	be.PutUint32(b[12:], 1)
	be.PutUint64(b[16:], 0x3208)
	b = next() // configure resources
	be.PutUint32(b, 2)
	be.PutUint64(b[8:], 0x3000)
	be.PutUint64(b[16:], 0x3100)
	be.PutUint32(b[24:], 2)
	be.PutUint32(b[28:], 2)
	be.PutUint32(b[32:], 4)
	b[40] = 2
	b = next() // create TX
	be.PutUint32(b, 5)
	be.PutUint64(b[16:], 0x4000)
	be.PutUint64(b[24:], 0x5000)
	be.PutUint32(b[32:], 1)
	b = next() // create RX
	be.PutUint32(b, 6)
	be.PutUint32(b[20:], 1)
	be.PutUint64(b[24:], 0x4040)
	be.PutUint64(b[32:], 0x10000)
	be.PutUint64(b[40:], 0x6000)
	be.PutUint32(b[48:], 2)
	b = next() // report stats with the minimum accepted length
	be.PutUint32(b, 12)
	be.PutUint64(b[8:], 72)
	be.PutUint64(b[16:], 0x7000)
	be.PutUint64(b[24:], 1000)
	for i, cmd := range cmds {
		copy(m.bytes[base+i*64:], cmd)
	}
	if err := q.Doorbell(uint32(len(cmds))); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Process(len(cmds)); err != nil {
		t.Fatal(err)
	}
	for i := range cmds {
		if s := be.Uint32(m.bytes[base+i*64+4:]); s != StatusPassed {
			t.Fatalf("command %d status %#x", i, s)
		}
	}
	for i := 0; i < 200; i++ {
		m.bytes[0x7000+i] = 0xa5
	}
	period, token := g.StatsSchedule()
	if period != 1000 {
		t.Fatalf("stats period %d", period)
	}
	if err := g.RefreshStatsIfCurrent(token); err != nil {
		t.Fatalf("undersized report failed the refresh: %v", err)
	}
	if err := g.RefreshStats(); err != nil {
		t.Fatalf("undersized report failed the refresh: %v", err)
	}
	for i, v := range m.bytes[0x7000 : 0x7000+200] {
		if v != 0xa5 {
			t.Fatalf("undersized report written at offset %d", i)
		}
	}
	if g.stats.skipped != 2 || g.stats.layoutSet {
		t.Fatalf("skipped=%d layoutSet=%v", g.stats.skipped, g.stats.layoutSet)
	}
	// A report sized for one TX and one RX queue is then published normally.
	var replacement [64]byte
	be.PutUint64(replacement[8:], 200)
	be.PutUint64(replacement[16:], 0x7000)
	be.PutUint64(replacement[24:], 1000)
	if status, _, _, err := g.prepareStats(replacement[:]); status != StatusPassed || err != nil {
		t.Fatalf("replace stats: status=%x err=%v", status, err)
	}
	if err := g.RefreshStats(); err != nil || be.Uint32(m.bytes[0x7000+200-64:]) != 65 || !g.stats.layoutSet {
		t.Fatalf("sized report not published: %v", err)
	}
}
