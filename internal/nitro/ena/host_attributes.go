// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

// Host attribute format: DPDK ENA definitions, BSD-3-Clause:
// https://github.com/DPDK/dpdk/blob/main/drivers/net/ena/base/ena_defs/ena_admin_defs.h

import (
	"encoding/binary"
	"fmt"
)

const hostInfoSize = 4096
const maxHostDebugSize = 1 << 20

type hostAttributes struct {
	info  []byte
	debug []byte
}

// HostAttributes returns independent snapshots supplied by the guest. The
// device never retains a guest DMA address after the command completes.
func (m *QueueManager) HostAttributes() (info, debug []byte, configured bool) {
	if m.host == nil {
		return nil, nil, false
	}
	return append([]byte(nil), m.host.info...), append([]byte(nil), m.host.debug...), true
}

func (m *QueueManager) prepareHostAttributes(req []byte, resp *[AdminCompletionSize]byte) (commit, rollback func(), err error) {
	if req[3]&6 != 0 || req[16]&^byte(3) != 0 || req[18] != 0 || req[19] != 0 {
		resp[2] = AdminStatusMalformed
		return nil, nil, nil
	}
	address := func(off int) uint64 {
		return uint64(binary.LittleEndian.Uint32(req[off:])) | uint64(binary.LittleEndian.Uint16(req[off+4:]))<<32
	}
	infoAddr, debugAddr := address(20), address(28)
	debugSize := binary.LittleEndian.Uint32(req[36:40])
	if binary.LittleEndian.Uint16(req[26:28]) != 0 || binary.LittleEndian.Uint16(req[34:36]) != 0 ||
		debugSize > maxHostDebugSize || (debugAddr == 0) != (debugSize == 0) {
		resp[2] = AdminStatusIllegal
		return nil, nil, nil
	}
	valid := func(addr, size, alignment uint64) bool {
		return addr != 0 && addr%alignment == 0 && addr < 1<<48 && size <= (1<<48)-addr && !m.occupied(addr, size)
	}
	if infoAddr != 0 && !valid(infoAddr, hostInfoSize, 4096) ||
		debugAddr != 0 && !valid(debugAddr, uint64(debugSize), 1) ||
		infoAddr != 0 && debugAddr != 0 && overlaps(infoAddr, hostInfoSize, debugAddr, uint64(debugSize)) {
		resp[2] = AdminStatusIllegal
		return nil, nil, nil
	}
	old := m.host
	if infoAddr == 0 && debugAddr == 0 {
		resp[2] = 0
		return func() { m.host = nil }, func() { m.host = old }, nil
	}
	next := &hostAttributes{}
	if infoAddr != 0 {
		next.info = make([]byte, hostInfoSize)
		if err := m.mem.ReadGuest(infoAddr, next.info); err != nil {
			return nil, nil, fmt.Errorf("read host info: %w", err)
		}
	}
	if debugSize != 0 {
		next.debug = make([]byte, debugSize)
		for offset := 0; offset < len(next.debug); {
			n := min(65536, len(next.debug)-offset)
			if err := m.mem.ReadGuest(debugAddr+uint64(offset), next.debug[offset:offset+n]); err != nil {
				return nil, nil, fmt.Errorf("read debug area: %w", err)
			}
			offset += n
		}
	}
	resp[2] = 0
	return func() { m.host = next }, func() { m.host = old }, nil
}
