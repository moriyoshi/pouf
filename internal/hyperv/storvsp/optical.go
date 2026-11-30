// SPDX-License-Identifier: MIT OR Apache-2.0

package storvsp

import (
	"fmt"
	"io"
	"os"
	"sync"
)

// OpticalFile is a read-only lease of a fixed-size ISO image. The caller must
// ensure its contents cannot change while attached. Closing it never removes or
// writes the source file. Open a fresh lease for each storage channel.
type OpticalFile struct {
	mu       sync.Mutex
	file     *os.File
	capacity int64
}

func OpenOpticalFile(path string) (_ *OpticalFile, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
		}
	}()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() < OpticalBlockSize || info.Size()%OpticalBlockSize != 0 {
		return nil, fmt.Errorf("optical image must be a regular file with a positive 2048-byte-aligned size")
	}
	return &OpticalFile{file: f, capacity: info.Size()}, nil
}

func (o *OpticalFile) Capacity() int64 { return o.capacity }
func (*OpticalFile) ReadOnly() bool    { return true }
func (o *OpticalFile) ReadAt(p []byte, off int64) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.file == nil {
		return 0, os.ErrClosed
	}
	if off < 0 || off > o.capacity || int64(len(p)) > o.capacity-off {
		return 0, io.EOF
	}
	return o.file.ReadAt(p, off)
}
func (*OpticalFile) WriteAt([]byte, int64) (int, error) { return 0, os.ErrPermission }
func (o *OpticalFile) Sync() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.file == nil {
		return os.ErrClosed
	}
	return nil
}
func (o *OpticalFile) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.file == nil {
		return nil
	}
	err := o.file.Close()
	o.file = nil
	return err
}
