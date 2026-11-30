// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

// ReleasedMSVMARM64SHA256 identifies Microsoft mu_msvm v26.0.50 ARM64
// release firmware (BSD-2-Clause-Patent). Compatibility is restricted to
// this exact byte sequence, not merely a matching version string.
const ReleasedMSVMARM64SHA256 = "8f5ec953388c3c28c7192f0e62b4bb833033805317e16cb5399dabfde7ebffe3"

// These instruction sites were verified against the executable PE sections of
// the pinned release and its BSD-licensed ARM64 hypercall assembly. The first
// two are early SEC calls; the remaining groups are copies of four library
// entry points. Only this exact firmware image can be transformed.
var releasedMSVMHVCOffsets = [...]uint32{
	0x49b4, 0x4ac4, 0x5f4f0, 0x5f538, 0x5f560, 0x5f584, 0x9427c, 0x942c4, 0x942ec, 0x94310,
	0xa6f44, 0xa6f8c, 0xa6fb4, 0xa6fd8, 0x1b388c, 0x1b38d4, 0x1b38fc, 0x1b3920,
	0x2c0b5c, 0x2c0ba4, 0x2c0bcc, 0x2c0bf0, 0x2f006c, 0x2f00b4, 0x2f00dc, 0x2f0100,
	0x2f6134, 0x2f617c, 0x2f61a4, 0x2f61c8, 0x30eb70, 0x30ebb8, 0x30ebe0, 0x30ec04,
	0x31923c, 0x319284, 0x3192ac, 0x3192d0, 0x31dc7c, 0x31dcc4, 0x31dcec, 0x31dd10,
	0x32603c, 0x326084, 0x3260ac, 0x3260d0, 0x32aea4, 0x32aeec, 0x32af14, 0x32af38,
	0x330604, 0x33064c, 0x330674, 0x330698, 0x34ce74, 0x34cebc, 0x34cee4, 0x34cf08,
	0x3ffe9c, 0x3ffee4, 0x3fff0c, 0x3fff30, 0x4108d0, 0x410918, 0x410940, 0x410964,
}

// PrepareReleasedMSVMARM64 returns a private firmware copy with the known HVC
// #1 instructions changed to HVC #0. The caller must enable the matching
// legacy-control KVM filters and dispatcher. This is not general binary
// rewriting: other firmware versions, debug builds and altered images fail.
// The original slice is never changed, including on failure.
func PrepareReleasedMSVMARM64(image []byte) ([]byte, error) {
	if fmt.Sprintf("%x", sha256.Sum256(image)) != ReleasedMSVMARM64SHA256 {
		return nil, fmt.Errorf("unsupported released MSVM firmware digest")
	}
	for _, off := range releasedMSVMHVCOffsets {
		if uint64(off)+4 > uint64(len(image)) || binary.LittleEndian.Uint32(image[off:]) != 0xd4000022 {
			return nil, fmt.Errorf("invalid pinned MSVM firmware instruction")
		}
	}
	patched := append([]byte(nil), image...)
	for _, off := range releasedMSVMHVCOffsets {
		binary.LittleEndian.PutUint32(patched[off:], 0xd4000002)
	}
	return patched, nil
}
