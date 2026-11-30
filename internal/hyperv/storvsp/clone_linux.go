// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package storvsp

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// cloneRawDisk creates an independent copy-on-write inode. A hard link would
// let guest writes modify the source and is never an acceptable substitute.
func cloneRawDisk(source, destination string) (bool, error) {
	return cloneRawWith(source, destination, func(dst, src *os.File) error {
		return unix.IoctlFileClone(int(dst.Fd()), int(src.Fd()))
	})
}

func cloneRawWith(source, destination string, clone func(*os.File, *os.File) error) (bool, error) {
	src, err := os.Open(source)
	if err != nil {
		return false, err
	}
	dst, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return false, errors.Join(err, src.Close())
	}
	cloneErr := clone(dst, src)
	closeErr := errors.Join(dst.Close(), src.Close())
	if cloneErr == nil && closeErr == nil {
		return true, nil
	}
	removeErr := os.Remove(destination)
	if closeErr != nil || removeErr != nil {
		return false, errors.Join(cloneErr, closeErr, removeErr)
	}
	if errors.Is(cloneErr, unix.EOPNOTSUPP) || errors.Is(cloneErr, unix.ENOTTY) ||
		errors.Is(cloneErr, unix.EXDEV) || errors.Is(cloneErr, unix.ENOSYS) || errors.Is(cloneErr, unix.EINVAL) {
		return false, nil
	}
	return false, cloneErr
}
