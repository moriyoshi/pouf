// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

import (
	"encoding/binary"
	"errors"
	"fmt"
)

var ErrQueueConfig = errors.New("unsupported or invalid ENA queue configuration")

// QueueConfig is a decoded queue description. It does not map guest memory:
// a future PCI adapter must validate and map the complete range before use.
type QueueConfig struct {
	Depth        uint16
	EntrySize    uint16
	Base         uint64
	Vector       uint32
	Interrupt    bool
	CompletionID uint16
	Direction    uint8
}

func queueAddress(raw []byte, depth, size, alignment uint16) (uint64, error) {
	lo := binary.LittleEndian.Uint32(raw[:4])
	hi := binary.LittleEndian.Uint16(raw[4:6])
	if binary.LittleEndian.Uint16(raw[6:8]) != 0 {
		return 0, fmt.Errorf("%w: reserved address bits", ErrQueueConfig)
	}
	base := uint64(hi)<<32 | uint64(lo)
	length := uint64(depth) * uint64(size)
	if base == 0 || base&uint64(alignment-1) != 0 || base+length > uint64(1)<<48 {
		return 0, fmt.Errorf("%w: queue address", ErrQueueConfig)
	}
	return base, nil
}

func queueDepth(depth uint16) bool {
	return depth >= 2 && depth <= 4096 && depth&(depth-1) == 0
}

// ParseCreateCQ validates physically contiguous host-memory completion queues.
// Completion entries must be naturally aligned; their ring need not begin on
// a page boundary and may span pages.
func ParseCreateCQ(request []byte) (QueueConfig, error) {
	var q QueueConfig
	if len(request) != AdminDescriptorSize || request[2] != 3 || request[3]&0xfe != 0 {
		return q, ErrQueueConfig
	}
	if request[4]&^byte(0x20) != 0 || request[5]&^byte(0x1f) != 0 {
		return q, ErrQueueConfig
	}
	words := request[5] & 0x1f
	q.Depth = binary.LittleEndian.Uint16(request[6:8])
	if (words != 2 && words != 4 && words != 8) || !queueDepth(q.Depth) {
		return QueueConfig{}, ErrQueueConfig
	}
	q.EntrySize = uint16(words) * 4
	q.Vector = binary.LittleEndian.Uint32(request[8:12])
	q.Interrupt = request[4]&0x20 != 0
	var err error
	q.Base, err = queueAddress(request[12:20], q.Depth, q.EntrySize, q.EntrySize)
	if err != nil {
		return QueueConfig{}, err
	}
	return q, nil
}

// ParseCreateSQ validates host-memory TX/RX queues with per-descriptor
// completions. Other placement and completion policies are not implemented.
func ParseCreateSQ(request []byte) (QueueConfig, error) {
	var q QueueConfig
	if len(request) != AdminDescriptorSize || request[2] != 1 || request[3]&0xfe != 0 {
		return q, ErrQueueConfig
	}
	if (request[4] != 0x20 && request[4] != 0x40) || request[5] != 0 ||
		request[6] != 1 || request[7] != 1 {
		return q, ErrQueueConfig
	}
	q.Direction = request[4] >> 5
	q.CompletionID = binary.LittleEndian.Uint16(request[8:10])
	q.Depth = binary.LittleEndian.Uint16(request[10:12])
	q.EntrySize = 16
	if !queueDepth(q.Depth) {
		return QueueConfig{}, ErrQueueConfig
	}
	var err error
	q.Base, err = queueAddress(request[12:20], q.Depth, q.EntrySize, 4096)
	if err != nil {
		return QueueConfig{}, err
	}
	return q, nil
}
