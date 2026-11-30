// SPDX-License-Identifier: MIT OR Apache-2.0

package gvnic

// gVNIC statistics layout: DPDK gVNIC interface, MIT:
// https://github.com/DPDK/dpdk/blob/main/drivers/net/gve/base/gve_adminq.h

import (
	"encoding/binary"
	"fmt"
)

type gqiStats struct {
	region             guestRange
	interval           uint64 // milliseconds
	layoutSet          bool
	layoutTX, layoutRX uint32
	// skipped counts refreshes withheld because the active queues do not
	// fit the registered report (see RefreshStats).
	skipped uint64
}

// StatsToken identifies one active report registration. Its fields are
// opaque; a token becomes invalid if the report or its manager is replaced.
type StatsToken struct {
	manager *GQIManager
	report  *gqiStats
}

// prepareStats registers the shared report. The NIC-owned records are the
// final four entries; the header and earlier entries belong to the guest.
func (m *GQIManager) prepareStats(cmd []byte) (uint32, func(), func(), error) {
	length := binary.BigEndian.Uint64(cmd[8:16])
	addr := binary.BigEndian.Uint64(cmd[16:24])
	interval := binary.BigEndian.Uint64(cmd[24:32])
	old := m.stats
	if length == 0 && addr == 0 && interval == 0 {
		m.stats = nil
		return StatusPassed, func() { m.stats = old }, nil, nil
	}
	r := guestRange{addr, length}
	if length < 72 || length > 65536 || (length-8)%16 != 0 || interval == 0 || interval > 86400000 || !r.valid(8) {
		return StatusInvalid, nil, nil, nil
	}
	// Replacement may reuse the previous report, but not any other live DMA region.
	m.stats = nil
	free := m.freeRanges([]guestRange{r})
	m.stats = old
	if !free {
		return StatusInvalid, nil, nil, nil
	}
	m.stats = &gqiStats{region: r, interval: interval}
	return StatusPassed, func() { m.stats = old }, nil, nil
}

// StatsInterval reports the timer period. A report must not outlive its queues;
// zero stops the transport timer until queues are created or a report is set.
func (m *GQIManager) StatsInterval() uint64 {
	if m.stats == nil || !m.hasQueues() {
		return 0
	}
	return m.stats.interval
}

// StatsSchedule returns the interval and identity of the currently active
// report. The manager must remain serialized while the token is checked.
func (m *GQIManager) StatsSchedule() (uint64, StatsToken) {
	interval := m.StatsInterval()
	if interval == 0 {
		return 0, StatsToken{}
	}
	return interval, StatsToken{manager: m, report: m.stats}
}

// RefreshStatsIfCurrent ignores a timer armed for an older registration.
func (m *GQIManager) RefreshStatsIfCurrent(token StatsToken) error {
	if token.manager != m || token.report == nil || token.report != m.stats || m.StatsInterval() == 0 {
		return nil
	}
	return m.RefreshStats()
}

// RefreshStats publishes only NIC-owned counters, preserving driver entries.
// A caller that discards a no-buffer frame explicitly accounts for that drop;
// retryable backpressure alone is not counted.
func (m *GQIManager) RefreshStats() error {
	if m.StatsInterval() == 0 {
		return nil
	}
	var ids []uint32
	for i := range m.rx {
		if m.rx[i].queue != nil {
			ids = append(ids, uint32(i))
		}
	}
	if len(ids) == 0 {
		return nil
	}
	raw := make([]byte, len(ids)*64)
	var txCount uint64
	for i := range m.tx {
		if m.tx[i].queue != nil {
			txCount++
		}
	}
	// The driver owns six TX and two RX entries per queue; never let
	// expansion of active queues overwrite those entries in an older report.
	// A report sized for a different queue set is a guest configuration
	// choice, not a device fault: withhold publication (counted) instead of
	// failing the endpoint, whether the mismatch appears before or after the
	// first publication fixed the layout.
	required := uint64(8) + 16*(6*txCount+6*uint64(len(ids)))
	if (m.stats.layoutSet && (uint64(m.stats.layoutTX) != txCount || int(m.stats.layoutRX) != len(ids))) || required > m.stats.region.size {
		m.stats.skipped++
		return nil
	}
	for i, id := range ids {
		for j, name := range [...]uint32{65, 66, 67, 68} {
			off := (i*4 + j) * 16
			binary.BigEndian.PutUint32(raw[off:], name)
			binary.BigEndian.PutUint32(raw[off+4:], id)
			if name == 66 {
				binary.BigEndian.PutUint64(raw[off+8:], m.rx[id].noBufferDrops)
			} else if name == 67 {
				binary.BigEndian.PutUint64(raw[off+8:], m.rx[id].oversizeDrops)
			}
		}
	}
	addr := m.stats.region.base + m.stats.region.size - uint64(len(raw))
	if err := m.mem.WriteGuest(addr, raw); err != nil {
		return fmt.Errorf("write gVNIC stats: %w", err)
	}
	m.stats.layoutSet, m.stats.layoutTX, m.stats.layoutRX = true, uint32(txCount), uint32(len(ids))
	return nil
}

// DropOversize records a frame too large for the transport ABI to copy. Its
// queue cannot be hashed without the frame, so attribute it to the first live
// RX queue. Return false while no receive queue exists, preserving backpressure.
func (m *GQIManager) DropOversize() bool {
	for id := range m.rx {
		if m.rx[id].queue != nil {
			m.rx[id].oversizeDrops++
			return true
		}
	}
	return false
}
