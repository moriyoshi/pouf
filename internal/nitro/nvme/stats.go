// SPDX-License-Identifier: MIT OR Apache-2.0

package nvme

// EBS performance counters are described in AWS documentation. The vendor
// page ID and layout are documented by the MIT-licensed AWS ebsnvme utility:
// https://docs.aws.amazon.com/ebs/latest/userguide/nvme-detailed-performance-stats.html
// https://github.com/amazonlinux/amazon-ec2-utils/blob/main/ebsnvme
// These are local emulator measurements, not AWS service metrics.
import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"time"
)

const (
	ebsStatsLogID   = 0xd0
	ebsStatsLogSize = 4096
	ebsStatsMagic   = 0x3c23b510
	ebsLatencyBins  = 16
)

type ebsStats struct {
	readOps, writeOps, readBytes, writeBytes, readUS, writeUS uint64
	readBins, writeBins                                       [ebsLatencyBins]uint32
}

func saturatingAdd(a, b uint64) uint64 {
	if b > math.MaxUint64-a {
		return math.MaxUint64
	}
	return a + b
}

// record is invoked only after an I/O completion has been published. The
// reported duration measures local command service, not time in an AWS queue.
func (s *ebsStats) record(cmd []byte, status uint16, blockSize uint32, elapsed time.Duration) {
	if status != 0 || (cmd[0] != 1 && cmd[0] != 2) {
		return
	}
	bytes := (uint64(binary.LittleEndian.Uint16(cmd[48:50])) + 1) * uint64(blockSize)
	micros := uint64(0)
	if elapsed > 0 {
		micros = uint64(elapsed / time.Microsecond)
	}
	bin := min(bits.Len64(micros), ebsLatencyBins-1)
	if cmd[0] == 2 {
		s.readOps = saturatingAdd(s.readOps, 1)
		s.readBytes = saturatingAdd(s.readBytes, bytes)
		s.readUS = saturatingAdd(s.readUS, micros)
		if s.readBins[bin] < math.MaxUint32 {
			s.readBins[bin]++
		}
	} else {
		s.writeOps = saturatingAdd(s.writeOps, 1)
		s.writeBytes = saturatingAdd(s.writeBytes, bytes)
		s.writeUS = saturatingAdd(s.writeUS, micros)
		if s.writeBins[bin] < math.MaxUint32 {
			s.writeBins[bin]++
		}
	}
}

// queuedRW counts submitted read/write entries which have not completed.
// Registers and all queues are serialized by the controller's owner.
func (r *Registers) queuedRW() (uint64, error) {
	var pending uint64
	for i := 1; i < len(r.io); i++ {
		state := &r.io[i]
		if !state.sqExists || state.queue == nil {
			continue
		}
		q := state.queue
		for slot := q.sqHead; slot != q.sqTail; slot = (slot + 1) % q.sqDepth {
			var opcode [1]byte
			if err := r.mem.ReadGuest(q.sqBase+uint64(slot)*adminSQEntrySize, opcode[:]); err != nil {
				return 0, fmt.Errorf("read pending EBS command: %w", err)
			}
			if opcode[0] == 1 || opcode[0] == 2 {
				pending++
			}
		}
	}
	return pending, nil
}

func (r *Registers) writeStatsLog(command []byte) (byte, error) {
	le := binary.LittleEndian
	d10 := le.Uint32(command[40:44])
	if command[1]&0xc3 != 0 || le.Uint32(command[4:8]) != 1 || d10&0x00007f00 != 0 ||
		d10&0xf0000000 != 0 || le.Uint64(command[16:24]) != 0 ||
		le.Uint64(command[44:52]) != 0 || le.Uint64(command[52:60]) != 0 || le.Uint32(command[60:64]) != 0 {
		return statusInvalidField, nil
	}
	queued, err := r.queuedRW()
	if err != nil {
		return 0, err
	}
	data := make([]byte, ebsStatsLogSize)
	le.PutUint32(data, ebsStatsMagic)
	for i, v := range [...]uint64{r.stats.readOps, r.stats.writeOps, r.stats.readBytes, r.stats.writeBytes, r.stats.readUS, r.stats.writeUS} {
		le.PutUint64(data[8+i*8:], v)
	}
	// No EBS or EC2 performance limits are modeled; exceeded-time fields stay zero.
	le.PutUint64(data[88:], queued)
	writeHistogram := func(off int, counts [ebsLatencyBins]uint32) {
		le.PutUint64(data[off:], ebsLatencyBins)
		for i, count := range counts {
			lower, upper := uint64(0), uint64(1)
			if i > 0 {
				lower, upper = uint64(1)<<(i-1), uint64(1)<<i
			}
			if i == ebsLatencyBins-1 {
				upper = math.MaxUint64
			}
			entry := data[off+8+i*24:]
			le.PutUint64(entry, lower)
			le.PutUint64(entry[8:], upper)
			le.PutUint32(entry[16:], count)
		}
	}
	writeHistogram(512, r.stats.readBins)
	writeHistogram(2056, r.stats.writeBins)
	// The AWS utility requests one dword beyond the 4096-byte page while
	// providing a 4096-byte buffer. Do not DMA past the actual page.
	length := min(int((d10>>16&0xfff)+1)*4, len(data))
	page := uint64(4096) << ((r.cc >> 7) & 15)
	if err := WritePRP(r.mem, page, le.Uint64(command[24:32]), le.Uint64(command[32:40]), data[:length]); err != nil {
		if errors.Is(err, ErrPRP) {
			return statusInvalidField, nil
		}
		return 0, fmt.Errorf("write EBS statistics log: %w", err)
	}
	return 0, nil
}
