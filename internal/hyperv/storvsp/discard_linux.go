// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package storvsp

import (
	"os"
	"syscall"
)

// A hole reads as zero. KEEP_SIZE prevents the operation from extending a disk.
func punchHole(file *os.File, offset, length int64) error {
	const keepSize, punch = 0x01, 0x02
	return syscall.Fallocate(int(file.Fd()), keepSize|punch, offset, length)
}
