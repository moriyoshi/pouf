// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

// Basic statistics wire layout: DPDK ENA definitions, BSD-3-Clause:
// https://github.com/DPDK/dpdk/blob/main/drivers/net/ena/base/ena_defs/ena_admin_defs.h

import "encoding/binary"

// Counters are device-wide and survive queue recreation. The transport must
// serialize admin, packet, and reset operations. TX segmentation counts each
// accepted wire frame, while RX counts a frame once when its buffers are owned.
// txDrops counts completed TX chains that no transport could carry.
type basicStats struct {
	txBytes, txPackets uint64
	rxBytes, rxPackets uint64
	rxDrops, txDrops   uint64
}

func (m *QueueManager) basicStats(req []byte, resp *[AdminCompletionSize]byte) {
	// A zero-filled request is the conventional basic device query. The
	// Ethernet scope also selects device-wide traffic; per-queue queries and
	// other statistic types are not implemented.
	if req[3]&6 != 0 || req[16] != 0 || req[17] > 1 {
		return
	}
	if req[18] != 0 || req[19] != 0 || binary.LittleEndian.Uint16(req[20:22]) != 0 ||
		(binary.LittleEndian.Uint16(req[22:24]) != 0 && binary.LittleEndian.Uint16(req[22:24]) != 0xffff) ||
		binary.LittleEndian.Uint64(req[24:32]) != 0 {
		resp[2] = AdminStatusIllegal
		return
	}
	resp[2] = 0
	for i, value := range [...]uint64{m.stats.txBytes, m.stats.txPackets, m.stats.rxBytes, m.stats.rxPackets, m.stats.rxDrops, m.stats.txDrops, 0} {
		binary.LittleEndian.PutUint64(resp[8+i*8:], value)
	}
}
